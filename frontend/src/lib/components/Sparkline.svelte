<script lang="ts">
  import { t } from '../i18n.svelte';

  export interface DataPoint {
    label: string;
    value: number;
  }

  interface Props {
    title: string;
    unit?: string;
    color?: string;
    points: DataPoint[];
    minFloor?: number | null;
    maxCeil?: number | null;
  }

  let {
    title,
    unit = '',
    color = '#38bdf8',
    points,
    minFloor = null,
    maxCeil = null,
  }: Props = $props();

  let hoveredIndex = $state<number | null>(null);

  const width = 340;
  const height = 96;
  const padX = 8;
  const padY = 10;

  let stats = $derived.by(() => {
    if (points.length === 0) {
      return { min: 0, max: 0, coords: [] as Array<{ x: number; y: number; pt: DataPoint }> };
    }
    const vals = points.map((p) => p.value);
    const min = minFloor !== null ? Math.min(minFloor, ...vals) : Math.min(...vals);
    const max = maxCeil !== null ? Math.max(maxCeil, ...vals) : Math.max(...vals);
    const span = max - min || 1;

    const coords = points.map((pt, i) => {
      const x =
        points.length === 1
          ? width / 2
          : padX + (i * (width - padX * 2)) / (points.length - 1);
      const y = height - padY - ((pt.value - min) * (height - padY * 2)) / span;
      return { x, y, pt };
    });

    return { min, max, coords };
  });

  let polyline = $derived(
    stats.coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' '),
  );

  let areaPath = $derived.by(() => {
    if (stats.coords.length < 2) return '';
    const first = stats.coords[0];
    const last = stats.coords[stats.coords.length - 1];
    const pts = stats.coords.map((c) => `L${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    return `M${first.x.toFixed(1)},${height - padY} ${pts} L${last.x.toFixed(1)},${height - padY} Z`;
  });

  let activePoint = $derived(
    hoveredIndex !== null && stats.coords[hoveredIndex]
      ? stats.coords[hoveredIndex]
      : stats.coords[stats.coords.length - 1] ?? null,
  );

  function handleMove(e: MouseEvent) {
    if (stats.coords.length < 2) return;
    const svg = e.currentTarget as SVGSVGElement;
    const rect = svg.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    hoveredIndex = Math.round(ratio * (stats.coords.length - 1));
  }
</script>

<div class="spark-card">
  <div class="spark-head">
    <span class="sub">{title}</span>
    {#if activePoint}
      <span class="spark-val" style="color: {color}">
        {activePoint.pt.value}{unit}
        <span class="sub">({activePoint.pt.label.slice(5, 16)})</span>
      </span>
    {/if}
  </div>

  {#if points.length < 2}
    <div class="empty sub">{t('sparkline.collecting')}</div>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <svg
      class="spark-svg"
      viewBox="0 0 {width} {height}"
      preserveAspectRatio="none"
      role="img"
      aria-label={title}
      onmousemove={handleMove}
      onmouseleave={() => (hoveredIndex = null)}
    >
      <path d={areaPath} fill={color} fill-opacity="0.12" />
      <polyline fill="none" stroke={color} stroke-width="2.2" points={polyline} />
      {#if activePoint}
        <circle cx={activePoint.x} cy={activePoint.y} r="3.6" fill={color} />
      {/if}
    </svg>
    <div class="spark-foot sub">
      <span>min {stats.min.toFixed(1)}{unit}</span>
      <span>max {stats.max.toFixed(1)}{unit}</span>
    </div>
  {/if}
</div>

<style>
  .spark-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.8rem;
  }
  .spark-head,
  .spark-foot {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.4rem;
    flex-wrap: wrap;
  }
  .spark-val {
    font-weight: 700;
    font-size: 0.88rem;
  }
  .spark-svg {
    width: 100%;
    height: 92px;
    display: block;
    margin: 0.4rem 0 0.25rem;
    cursor: crosshair;
  }
  .empty {
    padding: 1.6rem 0;
    text-align: center;
  }
</style>
