<script lang="ts">
  import { t } from '../i18n.svelte';
  import type { BlueprintInput, BlueprintPlan } from '../types';

  interface Props {
    initialInput: BlueprintInput;
    plan: BlueprintPlan | null;
    saving: boolean;
    onSave: (input: BlueprintInput) => Promise<void>;
  }

  let { initialInput, plan, saving, onSave }: Props = $props();

  let surface_m2 = $state(105);
  let floors = $state(1);
  let wall_material = $state('brique');
  let clients_total = $state(35);
  let iot_devices = $state(12);
  let camera_count = $state(0);
  let guest_wifi = $state(true);
  let work_vlan = $state(false);
  let has_poe_wiring = $state(true);
  let isp_bridge_mode = $state(true);

  $effect(() => {
    surface_m2 = initialInput.surface_m2;
    floors = initialInput.floors;
    wall_material = initialInput.wall_material;
    clients_total = initialInput.clients_total;
    iot_devices = initialInput.iot_devices;
    camera_count = initialInput.camera_count;
    guest_wifi = initialInput.guest_wifi;
    work_vlan = initialInput.work_vlan;
    has_poe_wiring = initialInput.has_poe_wiring;
    isp_bridge_mode = initialInput.isp_bridge_mode;
  });

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    await onSave({
      surface_m2: Number(surface_m2),
      floors: Number(floors),
      wall_material,
      clients_total: Number(clients_total),
      iot_devices: Number(iot_devices),
      camera_count: Number(camera_count),
      guest_wifi,
      work_vlan,
      has_poe_wiring,
      isp_bridge_mode,
    });
  }
</script>

<section class="card">
  <h2 class="card-title">
    <span>{t('bp.title')}</span>
    <span class="sub">{t('bp.subtitle')}</span>
  </h2>

  <form onsubmit={handleSubmit}>
    <div class="form-grid">
      <label>
        {t('bp.surface')}
        <input type="number" min="10" required bind:value={surface_m2} />
      </label>
      <label>
        {t('bp.floors')}
        <input type="number" min="1" max="5" required bind:value={floors} />
      </label>
      <label>
        {t('bp.walls')}
        <select bind:value={wall_material}>
          <option value="placo">{t('bp.wallPlaco')}</option>
          <option value="brique">{t('bp.wallBrique')}</option>
          <option value="beton">{t('bp.wallBeton')}</option>
        </select>
      </label>
      <label>
        {t('bp.clients')}
        <input type="number" min="1" required bind:value={clients_total} />
      </label>
      <label>
        {t('bp.iot')}
        <input type="number" min="0" required bind:value={iot_devices} />
      </label>
      <label>
        {t('bp.cameras')}
        <input type="number" min="0" required bind:value={camera_count} />
      </label>
    </div>

    <div class="checks">
      <label><input type="checkbox" bind:checked={guest_wifi} /> {t('bp.guestWifi')}</label>
      <label><input type="checkbox" bind:checked={work_vlan} /> {t('bp.workVlan')}</label>
      <label><input type="checkbox" bind:checked={has_poe_wiring} /> {t('bp.poe')}</label>
      <label><input type="checkbox" bind:checked={isp_bridge_mode} /> {t('bp.bridge')}</label>
    </div>

    <div style="margin-top: 1rem;">
      <button type="submit" class="btn" disabled={saving}>
        {saving ? t('bp.saving') : t('bp.submit')}
      </button>
    </div>
  </form>
</section>

{#if plan}
  <section class="card">
    <h2 class="card-title">
      <span>{t('bp.planTitle')}</span>
      <span class="badge info">{t('bp.apsRec', { count: plan.recommended_aps })}</span>
    </h2>

    {#if plan.vlan_specs.length > 0}
      <div class="table-wrap" style="margin-bottom: 1rem;">
        <table>
          <thead>
            <tr>
              <th>{t('bp.colVlan')}</th>
              <th>{t('bp.colZone')}</th>
              <th>{t('bp.colCidr')}</th>
              <th>{t('bp.colPurpose')}</th>
            </tr>
          </thead>
          <tbody>
            {#each plan.vlan_specs as v (v.id)}
              <tr>
                <td><strong>VLAN {v.id}</strong></td>
                <td>{v.name}</td>
                <td class="mono">{v.cidr}</td>
                <td class="sub">{v.purpose}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <div class="grid-2">
      <div>
        <div class="sub" style="margin-bottom: 0.4rem;"><strong>{t('bp.ssidStrategy')}</strong></div>
        <ul class="bullet-list">
          {#each plan.ssid_strategy as s}<li>{s}</li>{/each}
        </ul>

        <div class="sub" style="margin: 0.85rem 0 0.4rem;"><strong>{t('bp.radioNotes')}</strong></div>
        <ul class="bullet-list">
          {#each plan.radio_notes as n}<li>{n}</li>{/each}
        </ul>
      </div>

      <div>
        <div class="sub" style="margin-bottom: 0.4rem;"><strong>{t('bp.fwMatrix')}</strong></div>
        <ul class="bullet-list">
          {#each plan.firewall_rules as r}<li>{r}</li>{/each}
        </ul>
      </div>
    </div>
  </section>
{/if}

<style>
  .form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 0.75rem;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    font-size: 0.83rem;
    color: var(--text);
  }
  .checks {
    display: flex;
    flex-wrap: wrap;
    gap: 1.1rem;
    margin-top: 0.9rem;
  }
  .checks label {
    flex-direction: row;
    align-items: center;
    gap: 0.45rem;
    cursor: pointer;
  }
  .checks input {
    width: auto;
    margin: 0;
  }
  .bullet-list {
    margin: 0;
    padding-left: 1.15rem;
    font-size: 0.84rem;
    display: grid;
    gap: 0.32rem;
    color: var(--text);
  }
</style>
