interface MseSample {
  loss: number;
  isAnomaly: boolean;
}

const MAX_SAMPLES = 200;
const MIN_KDE_SAMPLES = 5;

export class ConfidenceCurve {
  private canvas: HTMLCanvasElement | null;
  private ctx: CanvasRenderingContext2D | null = null;
  private resizeObserver: ResizeObserver | null = null;
  private samples: MseSample[] = [];
  private currentThreshold = 0.0497;
  private cssWidth = 0;
  private cssHeight = 0;

  constructor(canvasId: string) {
    this.canvas = document.getElementById(canvasId) as HTMLCanvasElement | null;
    if (!this.canvas) return;
    this.ctx = this.canvas.getContext('2d');

    this.resize();
    if (this.canvas.parentElement) {
      this.resizeObserver = new ResizeObserver(() => this.resize());
      this.resizeObserver.observe(this.canvas.parentElement);
    }
    this.draw();
  }

  private resize(): void {
    if (!this.canvas || !this.ctx) return;
    const w = this.canvas.clientWidth;
    const h = this.canvas.clientHeight;
    if (w === 0 || h === 0) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this.canvas.width = Math.round(w * dpr);
    this.canvas.height = Math.round(h * dpr);
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    this.cssWidth = w;
    this.cssHeight = h;
    this.draw();
  }

  addPacket(loss: number, threshold: number, isAnomaly: boolean): void {
    if (!Number.isFinite(loss) || loss < 0) return;
    if (Number.isFinite(threshold) && threshold > 0) {
      this.currentThreshold = threshold;
    }
    this.samples.push({ loss, isAnomaly });
    if (this.samples.length > MAX_SAMPLES) {
      this.samples.shift();
    }
    (window as any).__OVERSIGHT_MSE_SAMPLES__ = this.samples.length;
    this.draw();
  }

  private quantile(sorted: number[], q: number): number {
    if (sorted.length === 0) return 0;
    const pos = Math.min(sorted.length - 1, Math.max(0, Math.floor(q * (sorted.length - 1))));
    return sorted[pos];
  }

  private draw(): void {
    if (!this.ctx || this.cssWidth <= 0 || this.cssHeight <= 0) return;
    const ctx = this.ctx;
    const w = this.cssWidth;
    const h = this.cssHeight;
    const padL = 8;
    const padR = 8;
    const padTop = 36;
    const padBottom = 22;
    const plotW = Math.max(10, w - padL - padR);
    const plotH = Math.max(10, h - padTop - padBottom);
    const baseY = padTop + plotH;

    ctx.clearRect(0, 0, w, h);

    const n = this.samples.length;
    const thresh = Math.max(0.005, this.currentThreshold);

    // Subtle baseline axis
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.14)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padL, baseY);
    ctx.lineTo(padL + plotW, baseY);
    ctx.stroke();

    if (n < MIN_KDE_SAMPLES) {
      // Honest warming state: zero fake bell curve before real samples arrive
      ctx.fillStyle = 'rgba(168, 179, 194, 0.9)';
      ctx.font = '10.5px Inter, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(`Collecting MSE samples: ${n}/${MIN_KDE_SAMPLES}`, w / 2, padTop + plotH * 0.45);
      ctx.textAlign = 'left';

      const maxWarm = thresh * 2.5;
      for (const s of this.samples) {
        const x = padL + Math.min(1, s.loss / maxWarm) * plotW;
        ctx.fillStyle = s.isAnomaly ? '#ef4444' : '#00e676';
        ctx.fillRect(x - 1.5, baseY - 10, 3, 10);
      }
      return;
    }

    const sorted = this.samples.map((s) => s.loss).sort((a, b) => a - b);
    const med = this.quantile(sorted, 0.5);
    const p95 = this.quantile(sorted, 0.95);
    const xMax = Math.min(Math.max(thresh * 4.5, p95 * 1.15), thresh * 10);
    const outliers = sorted.filter((v) => v > xMax).length;

    // Live stats line (guaranteed zero overlap between p95 and +N outliers)
    const p95Label = p95 > 0.5 ? '>0.50' : p95.toFixed(3);
    const statsText = `n=${n} | med ${med.toFixed(3)} | p95 ${p95Label}`;
    ctx.fillStyle = 'rgba(168, 179, 194, 0.9)';
    ctx.font = '10px "Courier New", monospace';
    ctx.textAlign = 'left';
    ctx.fillText(statsText, padL, 12);
    if (outliers > 0) {
      const outText = `+${outliers} out`;
      ctx.fillStyle = '#f87171';
      ctx.textAlign = 'right';
      ctx.fillText(outText, padL + plotW, 12);
      ctx.textAlign = 'left';
    }

    // Sharp adaptive Gaussian KDE so small sample counts show distinct normal/anomaly peaks
    const bins = 64;
    const bw = Math.max(xMax * 0.045, 0.006);

    const ys = new Array<number>(bins + 1).fill(0);
    let yMax = 0;
    for (let i = 0; i <= bins; i++) {
      const xv = (i / bins) * xMax;
      let sum = 0;
      for (let j = 0; j < n; j++) {
        const u = (xv - this.samples[j].loss) / bw;
        sum += Math.exp(-0.5 * u * u);
      }
      const density = sum / (n * bw);
      ys[i] = density;
      if (density > yMax) yMax = density;
    }
    const normY = yMax > 0 ? yMax : 1;

    // Filled KDE curve
    ctx.beginPath();
    ctx.moveTo(padL, baseY);
    for (let i = 0; i <= bins; i++) {
      const x = padL + (i / bins) * plotW;
      const y = baseY - (ys[i] / normY) * (plotH - 6);
      ctx.lineTo(x, y);
    }
    ctx.lineTo(padL + plotW, baseY);
    ctx.closePath();

    const grad = ctx.createLinearGradient(padL, 0, padL + plotW, 0);
    const threshFrac = Math.min(0.95, Math.max(0.05, thresh / xMax));
    grad.addColorStop(0, 'rgba(0, 230, 118, 0.28)');
    grad.addColorStop(Math.max(0, threshFrac - 0.05), 'rgba(0, 230, 118, 0.10)');
    grad.addColorStop(threshFrac, 'rgba(245, 158, 11, 0.20)');
    grad.addColorStop(1, 'rgba(239, 68, 68, 0.34)');
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.strokeStyle = 'rgba(226, 232, 240, 0.55)';
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    for (let i = 0; i <= bins; i++) {
      const x = padL + (i / bins) * plotW;
      const y = baseY - (ys[i] / normY) * (plotH - 6);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();

    // Recent sample ticks along X-axis
    const tail = this.samples.slice(-30);
    for (const s of tail) {
      const x = padL + Math.min(1, s.loss / xMax) * plotW;
      ctx.fillStyle = s.isAnomaly ? 'rgba(239, 68, 68, 0.85)' : 'rgba(0, 230, 118, 0.65)';
      ctx.fillRect(x - 1, baseY - 5, 2, 5);
    }

    // Threshold marker
    const threshX = padL + Math.min(1, thresh / xMax) * plotW;
    ctx.strokeStyle = 'rgba(245, 158, 11, 0.78)';
    ctx.setLineDash([4, 3]);
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    ctx.moveTo(threshX, padTop);
    ctx.lineTo(threshX, baseY);
    ctx.stroke();
    ctx.setLineDash([]);

    ctx.fillStyle = '#f59e0b';
    ctx.font = '10px Inter, sans-serif';
    ctx.textAlign = threshX > w * 0.7 ? 'right' : 'left';
    ctx.fillText(`T=${thresh.toFixed(3)}`, threshX + (threshX > w * 0.7 ? -4 : 4), padTop - 8);

    // X-axis labels
    ctx.fillStyle = 'rgba(168, 179, 194, 0.85)';
    ctx.font = '9.5px "Courier New", monospace';
    ctx.textAlign = 'left';
    ctx.fillText('0.00', padL, h - 5);
    ctx.textAlign = 'right';
    ctx.fillText(`${xMax.toFixed(2)}`, padL + plotW, h - 5);
    ctx.textAlign = 'left';
  }
}

export let confidenceViz: ConfidenceCurve | null = null;

export function initConfidenceCurve(): void {
  confidenceViz = new ConfidenceCurve('confidenceCanvas');
}
