/**
 * ZTNA Gateway - Zero-Dependency Interactive Canvas Charts
 * Renders cybersecurity bar and donut visualizations cleanly offline and online.
 */

function drawRoundedRect(ctx, x, y, w, h, radii) {
  if (typeof ctx.roundRect === "function") {
    ctx.roundRect(x, y, w, h, radii);
    return;
  }
  const r = Array.isArray(radii) ? radii[0] : radii;
  ctx.rect(x, y, w, h);
  if (r > 0) {
    // Fallback clean rect on legacy browsers
    ctx.rect(x, y, w, h);
  }
}

function renderBarChart(canvasId, items) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !items || items.length === 0) return;

  const parent = canvas.parentElement;
  const dpr = window.devicePixelRatio || 1;
  const width = parent.clientWidth || 420;
  const height = parent.clientHeight || 240;

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;

  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);

  const pad = { top: 24, right: 20, bottom: 44, left: 42 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const maxVal = Math.max(1, ...items.map((i) => i.value));
  const stepCount = 4;

  // Grid lines & Y-axis labels
  ctx.font = "11px Segoe UI, sans-serif";
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";

  for (let s = 0; s <= stepCount; s++) {
    const y = pad.top + (plotH * s) / stepCount;
    const val = Math.round(maxVal * (1 - s / stepCount));
    ctx.strokeStyle = "rgba(148, 163, 184, 0.15)";
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();

    ctx.fillStyle = "#94a3b8";
    ctx.fillText(String(val), pad.left - 8, y);
  }

  // Bars
  const slotW = plotW / items.length;
  const barW = Math.min(54, slotW * 0.56);

  items.forEach((item, idx) => {
    const x = pad.left + idx * slotW + (slotW - barW) / 2;
    const barH = (item.value / maxVal) * plotH;
    const y = pad.top + plotH - barH;

    // Bar glow
    ctx.save();
    ctx.shadowColor = item.color;
    ctx.shadowBlur = 12;
    ctx.fillStyle = item.color;
    ctx.beginPath();
    drawRoundedRect(ctx, x, y, barW, Math.max(barH, 3), [6, 6, 0, 0]);
    ctx.fill();
    ctx.restore();

    // Value label
    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 12px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(String(item.value), x + barW / 2, y - 10);

    // X label
    ctx.fillStyle = "#cbd5e1";
    ctx.font = "11px Segoe UI, sans-serif";
    ctx.fillText(item.label, x + barW / 2, pad.top + plotH + 18);
  });
}

function renderDonutChart(canvasId, items) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !items || items.length === 0) return;

  const parent = canvas.parentElement;
  const dpr = window.devicePixelRatio || 1;
  const width = parent.clientWidth || 420;
  const height = parent.clientHeight || 240;

  canvas.width = width * dpr;
  canvas.height = height * dpr;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;

  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);

  const total = items.reduce((acc, i) => acc + i.value, 0);
  const cx = Math.min(width * 0.34, 130);
  const cy = height / 2;
  const radius = Math.min(cx - 20, cy - 20, 82);
  const innerRadius = radius * 0.58;

  if (total === 0) {
    ctx.fillStyle = "#94a3b8";
    ctx.font = "13px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("No device telemetry yet", width / 2, height / 2);
    return;
  }

  let startAngle = -Math.PI / 2;
  items.forEach((item) => {
    if (item.value <= 0) return;
    const slice = (item.value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.arc(cx, cy, radius, startAngle, startAngle + slice);
    ctx.arc(cx, cy, innerRadius, startAngle + slice, startAngle, true);
    ctx.closePath();
    ctx.fillStyle = item.color;
    ctx.fill();
    startAngle += slice;
  });

  // Center total text
  ctx.fillStyle = "#ffffff";
  ctx.font = "bold 20px Segoe UI, sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(String(total), cx, cy - 6);
  ctx.fillStyle = "#94a3b8";
  ctx.font = "11px Segoe UI, sans-serif";
  ctx.fillText("Devices", cx, cy + 12);

  // Legend on the right
  const legendX = cx + radius + 34;
  let legendY = cy - (items.length * 26) / 2 + 10;

  items.forEach((item) => {
    ctx.fillStyle = item.color;
    ctx.beginPath();
    drawRoundedRect(ctx, legendX, legendY - 6, 12, 12, 3);
    ctx.fill();

    ctx.fillStyle = "#e6f1ff";
    ctx.font = "12px Segoe UI, sans-serif";
    ctx.textAlign = "left";
    ctx.fillText(`${item.label}: ${item.value}`, legendX + 20, legendY);
    legendY += 28;
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const authCanvas = document.getElementById("authMetricsChart");
  if (authCanvas && window.ZTNA_CHART_DATA) {
    const drawAll = () => {
      renderBarChart("authMetricsChart", window.ZTNA_CHART_DATA.authMetrics);
      renderDonutChart("deviceTrustChart", window.ZTNA_CHART_DATA.deviceTrust);
    };
    drawAll();
    window.addEventListener("resize", drawAll);
  }
});
