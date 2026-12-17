<script lang="ts">
  import { formatChartTime } from '../lib/format.ts';
  import type { RRDTimeframe } from '../lib/types.ts';

  export interface ChartSeries {
    label: string;
    colorVar: string;
    values: Array<number | null>;
    fillArea?: boolean;
    dashed?: boolean;
  }

  interface Props {
    title: string;
    subtitle?: string;
    timeframe: RRDTimeframe;
    timestamps: number[];
    series: ChartSeries[];
    formatValue: (v: number) => string;
    yMaxHint?: number;
    emptyText?: string;
  }

  interface PlotPoint {
    index: number;
    x: number;
    y: number;
    value: number;
  }

  interface SeriesStats {
    label: string;
    color: string;
    dashed: boolean;
    current: number | null;
    avg: number | null;
    peak: number | null;
    segments: PlotPoint[][];
    fillArea: boolean;
  }

  const VIEW_W = 600;
  const VIEW_H = 210;
  const PAD_LEFT = 68;
  const PAD_RIGHT = 14;
  const PAD_TOP = 12;
  const PAD_BOTTOM = 26;
  const PLOT_W = VIEW_W - PAD_LEFT - PAD_RIGHT;
  const PLOT_H = VIEW_H - PAD_TOP - PAD_BOTTOM;
  const BASELINE_Y = PAD_TOP + PLOT_H;

  let {
    title,
    subtitle,
    timeframe,
    timestamps,
    series,
    formatValue,
    yMaxHint,
    emptyText = 'No telemetry samples recorded for this timeframe.',
  }: Props = $props();

  let svgEl = $state<SVGSVGElement | null>(null);
  let activeIndex = $state<number | null>(null);

  function cssColor(colorVar: string): string {
    return colorVar.startsWith('var(') ? colorVar : `var(${colorVar})`;
  }

  function isValidNumber(v: number | null | undefined): v is number {
    return typeof v === 'number' && Number.isFinite(v);
  }

  let pointCount = $derived(timestamps.length);

  let yMax = $derived.by(() => {
    let rawMax = 0;
    for (const s of series) {
      for (let i = 0; i < pointCount; i += 1) {
        const val = s.values[i];
        if (isValidNumber(val) && val > rawMax) {
          rawMax = val;
        }
      }
    }
    if (yMaxHint !== undefined && Number.isFinite(yMaxHint) && yMaxHint > 0) {
      return Math.max(yMaxHint, rawMax);
    }
    if (rawMax <= 0) {
      return 2;
    }
    return rawMax * 1.12;
  });

  function xAt(index: number): number {
    if (pointCount <= 1) {
      return PAD_LEFT + PLOT_W / 2;
    }
    return PAD_LEFT + (index / (pointCount - 1)) * PLOT_W;
  }

  function yAt(value: number, maxVal: number): number {
    const clamped = Math.max(0, Math.min(maxVal, value));
    return BASELINE_Y - (clamped / maxVal) * PLOT_H;
  }

  let computedSeries = $derived.by<SeriesStats[]>(() => {
    const maxVal = yMax;
    const singleSeries = series.length === 1;

    return series.map((s) => {
      const segments: PlotPoint[][] = [];
      let currentSeg: PlotPoint[] = [];
      let sum = 0;
      let count = 0;
      let peak: number | null = null;
      let current: number | null = null;

      for (let i = 0; i < pointCount; i += 1) {
        const raw = s.values[i];
        if (isValidNumber(raw)) {
          const val = Math.max(0, raw);
          sum += val;
          count += 1;
          current = val;
          if (peak === null || val > peak) {
            peak = val;
          }
          currentSeg.push({
            index: i,
            x: xAt(i),
            y: yAt(val, maxVal),
            value: val,
          });
        } else if (currentSeg.length > 0) {
          segments.push(currentSeg);
          currentSeg = [];
        }
      }
      if (currentSeg.length > 0) {
        segments.push(currentSeg);
      }

      return {
        label: s.label,
        color: cssColor(s.colorVar),
        dashed: Boolean(s.dashed),
        current,
        avg: count > 0 ? sum / count : null,
        peak,
        segments,
        fillArea: s.fillArea ?? singleSeries,
      };
    });
  });

  let hasAnyData = $derived(computedSeries.some((s) => s.segments.length > 0));

  let xTicks = $derived.by(() => {
    if (pointCount === 0) {
      return [] as Array<{ index: number; x: number; label: string; anchor: 'start' | 'middle' | 'end' }>;
    }
    if (pointCount === 1) {
      return [
        {
          index: 0,
          x: xAt(0),
          label: formatChartTime(timestamps[0], timeframe),
          anchor: 'middle' as const,
        },
      ];
    }

    const rawIndices = [
      0,
      Math.round((pointCount - 1) / 3),
      Math.round(((pointCount - 1) * 2) / 3),
      pointCount - 1,
    ];
    const seen = new Set<number>();
    const ticks: Array<{ index: number; x: number; label: string; anchor: 'start' | 'middle' | 'end' }> =
      [];

    for (const idx of rawIndices) {
      if (seen.has(idx)) {
        continue;
      }
      seen.add(idx);
      const anchor = idx === 0 ? 'start' : idx === pointCount - 1 ? 'end' : 'middle';
      ticks.push({
        index: idx,
        x: xAt(idx),
        label: formatChartTime(timestamps[idx], timeframe),
        anchor,
      });
    }
    return ticks;
  });

  let yTicks = $derived([
    { y: BASELINE_Y, label: formatValue(0) },
    { y: PAD_TOP + PLOT_H / 2, label: formatValue(yMax / 2) },
    { y: PAD_TOP, label: formatValue(yMax) },
  ]);

  function buildLinePath(points: PlotPoint[]): string {
    return points
      .map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`)
      .join(' ');
  }

  function buildAreaPath(points: PlotPoint[]): string {
    const first = points[0];
    const last = points[points.length - 1];
    const line = points
      .map((pt) => `L ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`)
      .join(' ');
    return `M ${first.x.toFixed(2)} ${BASELINE_Y.toFixed(2)} ${line} L ${last.x.toFixed(2)} ${BASELINE_Y.toFixed(2)} Z`;
  }

  function updateActiveFromClientX(clientX: number): void {
    if (!svgEl || pointCount === 0) {
      return;
    }
    const rect = svgEl.getBoundingClientRect();
    if (rect.width <= 0) {
      return;
    }
    const svgX = ((clientX - rect.left) / rect.width) * VIEW_W;
    const clampedRatio = Math.max(0, Math.min(1, (svgX - PAD_LEFT) / PLOT_W));
    const idx = pointCount === 1 ? 0 : Math.round(clampedRatio * (pointCount - 1));
    activeIndex = Math.max(0, Math.min(pointCount - 1, idx));
  }

  function handlePointerMove(event: PointerEvent): void {
    if (!hasAnyData) {
      return;
    }
    updateActiveFromClientX(event.clientX);
  }

  function handlePointerLeave(): void {
    activeIndex = null;
  }

  function handleKeyDown(event: KeyboardEvent): void {
    if (!hasAnyData || pointCount === 0) {
      return;
    }
    if (event.key === 'ArrowLeft') {
      event.preventDefault();
      activeIndex = activeIndex === null ? pointCount - 1 : Math.max(0, activeIndex - 1);
    } else if (event.key === 'ArrowRight') {
      event.preventDefault();
      activeIndex = activeIndex === null ? 0 : Math.min(pointCount - 1, activeIndex + 1);
    } else if (event.key === 'Home') {
      event.preventDefault();
      activeIndex = 0;
    } else if (event.key === 'End') {
      event.preventDefault();
      activeIndex = pointCount - 1;
    } else if (event.key === 'Escape' && activeIndex !== null) {
      event.preventDefault();
      activeIndex = null;
    }
  }

  function formatStat(val: number | null): string {
    return val === null ? '—' : formatValue(val);
  }

  let activeReadout = $derived.by(() => {
    if (activeIndex === null || activeIndex < 0 || activeIndex >= pointCount) {
      return null;
    }
    const cursorIdx = activeIndex;
    const ts = timestamps[cursorIdx];
    const items = computedSeries.map((s, idx) => {
      const raw = series[idx]?.values[cursorIdx];
      return {
        label: s.label,
        color: s.color,
        valueText: isValidNumber(raw) ? formatValue(Math.max(0, raw)) : '—',
      };
    });
    return {
      timeLabel: formatChartTime(ts, timeframe),
      items,
    };
  });
</script>

<article class="chart-card">
  <header class="chart-card-head">
    <div class="chart-title-block">
      <h3 class="chart-title">{title}</h3>
      {#if series.length > 1}
        <div class="chart-legend" aria-label={`${title} series`}>
          {#each computedSeries as s (s.label)}
            <span class="chart-legend-item">
              <span
                class="chart-swatch"
                data-dashed={s.dashed}
                style:--swatch-color={s.color}
                aria-hidden="true"
              ></span>
              <span>{s.label}</span>
            </span>
          {/each}
        </div>
      {/if}
    </div>

    <div class="chart-readout" aria-live="polite">
      {#if activeReadout}
        <span class="chart-readout-time">{activeReadout.timeLabel}</span>
        {#each activeReadout.items as item (item.label)}
          <span class="chart-readout-val">
            {#if activeReadout.items.length > 1}
              <span class="chart-readout-dot" style:background-color={item.color} aria-hidden="true"></span>
              <span>{item.label}:</span>
            {/if}
            <strong>{item.valueText}</strong>
          </span>
        {/each}
      {:else if subtitle}
        <span class="chart-subtitle">{subtitle}</span>
      {/if}
    </div>
  </header>

  {#if !hasAnyData}
    <div class="chart-empty">
      <p>{emptyText}</p>
    </div>
  {:else}
    <div class="chart-svg-wrap">
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
      <svg
        bind:this={svgEl}
        class="chart-svg"
        viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
        role="img"
        tabindex="0"
        aria-label={`${title} chart. Use left and right arrow keys to inspect samples.`}
        onpointerdown={handlePointerMove}
        onpointermove={handlePointerMove}
        onpointerleave={handlePointerLeave}
        onkeydown={handleKeyDown}
        onblur={handlePointerLeave}
      >
        {#each yTicks as tick, idx (idx)}
          <line
            class="chart-gridline"
            x1={PAD_LEFT}
            y1={tick.y}
            x2={PAD_LEFT + PLOT_W}
            y2={tick.y}
          />
          <text
            class="chart-axis-text"
            x={PAD_LEFT - 8}
            y={tick.y + 4}
            text-anchor="end"
          >
            {tick.label}
          </text>
        {/each}

        {#each xTicks as tick (tick.index)}
          <text
            class="chart-axis-text"
            x={tick.x}
            y={VIEW_H - 6}
            text-anchor={tick.anchor}
          >
            {tick.label}
          </text>
        {/each}

        {#each computedSeries as s (s.label)}
          {#each s.segments as seg, segIdx (segIdx)}
            {#if seg.length >= 2}
              {#if s.fillArea}
                <path
                  class="chart-area"
                  d={buildAreaPath(seg)}
                  fill={s.color}
                />
              {/if}
              <path
                class="chart-line"
                d={buildLinePath(seg)}
                stroke={s.color}
                stroke-dasharray={s.dashed ? '5 4' : undefined}
              />
            {:else if seg.length === 1}
              <circle
                cx={seg[0].x}
                cy={seg[0].y}
                r="3"
                fill={s.color}
              />
            {/if}
          {/each}
        {/each}

        {#if activeIndex !== null && activeIndex >= 0 && activeIndex < pointCount}
          {@const cursorX = xAt(activeIndex)}
          <line
            class="chart-cursor-line"
            x1={cursorX}
            y1={PAD_TOP}
            x2={cursorX}
            y2={BASELINE_Y}
          />
          {#each computedSeries as s, idx (s.label)}
            {@const raw = series[idx]?.values[activeIndex]}
            {#if isValidNumber(raw)}
              <circle
                class="chart-cursor-dot"
                cx={cursorX}
                cy={yAt(Math.max(0, raw), yMax)}
                r="4"
                fill={s.color}
              />
            {/if}
          {/each}
        {/if}
      </svg>
    </div>

    <div class="chart-stats">
      {#each computedSeries as s (s.label)}
        <div class="chart-stat-row">
          {#if computedSeries.length > 1}
            <span class="chart-stat-label">
              <span
                class="chart-swatch"
                data-dashed={s.dashed}
                style:--swatch-color={s.color}
                aria-hidden="true"
              ></span>
              <span>{s.label}</span>
            </span>
          {/if}
          <span class="chart-stat-values">
            <span>Current <strong>{formatStat(s.current)}</strong></span>
            <span aria-hidden="true">·</span>
            <span>Avg <strong>{formatStat(s.avg)}</strong></span>
            <span aria-hidden="true">·</span>
            <span>Peak <strong>{formatStat(s.peak)}</strong></span>
          </span>
        </div>
      {/each}
    </div>
  {/if}
</article>
