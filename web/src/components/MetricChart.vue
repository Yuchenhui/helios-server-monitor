<script setup lang="ts">
import { LineChart, type LineSeriesOption } from "echarts/charts";
import { GridComponent, TooltipComponent } from "echarts/components";
import * as echarts from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { bytes, duration, percent } from "../format";
import { token } from "../theme";
import type { Series } from "../types";

const props = defineProps<{
  title: string;
  unit: string;
  series: Series | null;
  loading: boolean;
  error: string;
  theme: "light" | "dark";
}>();

echarts.use([LineChart, GridComponent, TooltipComponent, CanvasRenderer]);

const host = ref<HTMLDivElement | null>(null);
let chart: echarts.EChartsType | null = null;
let observer: ResizeObserver | null = null;

function formatValue(value: number): string {
  switch (props.unit) {
    case "pct":
      return percent(value);
    case "bytes":
      return bytes(value);
    case "bytes_per_second":
      return `${bytes(value)}/s`;
    case "seconds":
      return duration(value);
    case "milliseconds":
      return `${value.toFixed(0)} ms`;
    case "count":
      return value.toLocaleString(undefined, { maximumFractionDigits: 2 });
    default:
      return `${value.toFixed(2)} ${props.unit}`;
  }
}

function line(name: string, data: [number, number | null][], color: string, dashed: boolean): LineSeriesOption {
  return {
    name,
    type: "line",
    showSymbol: data.length < 3,
    symbolSize: 4,
    connectNulls: false,
    data,
    lineStyle: { width: dashed ? 1 : 1.6, type: dashed ? "dotted" : "solid", color, opacity: dashed ? 0.7 : 1 },
    itemStyle: { color },
    emphasis: { focus: "series" },
  };
}

function render() {
  if (!chart) return;
  const series = props.series;
  if (!series || series.points.length === 0) {
    chart.clear();
    chart.setOption({
      title: {
        text: props.error ? "Series unavailable" : "No stored points for this range",
        left: "center",
        top: "middle",
        textStyle: { color: token("--text-faint"), fontSize: 12, fontWeight: "normal" },
      },
    });
    return;
  }
  const accent = token("--accent");
  const faint = token("--text-faint");
  const lineColor = token("--line");

  const avg: [number, number | null][] = series.points.map((p) => [
    new Date(p.at).getTime(),
    p.missing ? null : p.avg,
  ]);
  const options: LineSeriesOption[] = [line("avg", avg, accent, false)];
  if (series.step_seconds > 0) {
    options.push(
      line(
        "min",
        series.points.map((p) => [new Date(p.at).getTime(), p.missing ? null : p.min]),
        faint,
        true,
      ),
      line(
        "max",
        series.points.map((p) => [new Date(p.at).getTime(), p.missing ? null : p.max]),
        faint,
        true,
      ),
    );
  }

  chart.setOption(
    {
      animation: false,
      backgroundColor: "transparent",
      grid: { left: 54, right: 12, top: 18, bottom: 26 },
      tooltip: {
        trigger: "axis",
        backgroundColor: token("--bg-raised"),
        borderColor: lineColor,
        textStyle: { color: token("--text"), fontSize: 11 },
        valueFormatter: (value: unknown) =>
          value === null || value === undefined ? "no data" : formatValue(Number(value)),
      },
      xAxis: {
        type: "time",
        axisLine: { lineStyle: { color: lineColor } },
        axisTick: { show: false },
        splitLine: { show: false },
        axisLabel: { color: faint, fontSize: 10, hideOverlap: true },
      },
      yAxis: {
        type: "value",
        scale: true,
        splitNumber: 3,
        axisLabel: { color: faint, fontSize: 10, formatter: (value: number) => formatValue(value) },
        splitLine: { lineStyle: { color: lineColor, opacity: 0.6 } },
      },
      series: options,
    },
    true,
  );
}

onMounted(() => {
  if (!host.value) return;
  chart = echarts.init(host.value, undefined, { renderer: "canvas" });
  observer = new ResizeObserver(() => chart?.resize());
  observer.observe(host.value);
  render();
});

watch(
  () => props.series,
  () => render(),
);
watch(
  () => [props.theme, props.error],
  () => render(),
);

onBeforeUnmount(() => {
  observer?.disconnect();
  chart?.dispose();
  chart = null;
});
</script>

<template>
  <figure class="chart-card">
    <header>
      <h3>{{ title }}</h3>
      <span class="unit mono">{{ unit }}</span>
    </header>
    <div class="chart-body">
      <div ref="host" class="chart-host"></div>
      <div v-if="loading && !series" class="chart-overlay" role="status">Loading series…</div>
      <div v-else-if="error" class="chart-overlay" role="alert">{{ error }}</div>
    </div>
  </figure>
</template>
