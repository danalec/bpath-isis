#!/usr/bin/env python3
"""Render self-contained zero-CDN SVG benchmark dashboard for bpath-isis."""

from __future__ import annotations

import html
import json
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    in_json = root / "results" / "bpath_isis_bench.json"
    out_html = root / "results" / "bpath_isis_report.html"

    data = json.loads(in_json.read_text(encoding="utf-8"))
    prov = data["provenance"]
    w = data["workloads"]
    fa = w["flex_algo_8slice_2500"]
    tl = w["tilfa_full_500"]
    n2 = w["n2_sweep_80"]
    hs = w["hyperscale_10k"]

    bars = [
        ("8-Flex-Algo Batch (2.5K rtrs)", fa["speedup_mt_vs_nx"], f"{fa['bpath_isis_mt_ms']:.2f} ms vs {fa['networkx_ms']:.1f} ms NX"),
        ("Full TI-LFA Audit (500 rtrs)", tl["speedup_mt_vs_nx"], f"{tl['bpath_isis_mt_ms']:.2f} ms vs {tl['networkx_projected_ms']:.0f} ms NX"),
        (f"Full N-2 Sweep ({n2['scenarios']:,} states)", n2["speedup_mt_vs_nx"], f"{n2['bpath_isis_mt_ms']:.2f} ms vs {n2['networkx_projected_ms']:.0f} ms NX"),
        ("Hyperscale 10K ECMP SPF", hs["speedup_vs_nx"], f"{hs['bpath_isis_spf_ms']:.3f} ms vs {hs['networkx_spf_ms']:.1f} ms NX"),
    ]
    max_sp = max(b[1] for b in bars)

    svg_rows = []
    for idx, (label, sp, detail) in enumerate(bars):
        y = 32 + idx * 62
        width = max(12.0, (sp / max_sp) * 440.0)
        svg_rows.append(
            f'<text x="16" y="{y + 18}" fill="#e2e8f0" font-size="13" font-family="monospace">{html.escape(label)}</text>'
            f'<rect x="265" y="{y + 2}" width="{width:.1f}" height="24" rx="4" fill="#38bdf8"/>'
            f'<text x="{275 + width:.1f}" y="{y + 19}" fill="#7dd3fc" font-weight="bold" font-size="13" font-family="monospace">{sp:.1f}x</text>'
            f'<text x="265" y="{y + 42}" fill="#94a3b8" font-size="11" font-family="monospace">{html.escape(detail)}</text>'
        )

    svg_markup = (
        '<svg viewBox="0 0 820 285" width="100%" role="img" aria-label="bpath-isis speedup chart">'
        '<rect width="820" height="285" rx="10" fill="#0f172a" stroke="#1e293b"/>'
        + "".join(svg_rows)
        + "</svg>"
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>bpath-isis v{html.escape(data['version'])} — Bare-Metal Service Provider IS-IS Benchmark Report</title>
<style>
  body {{ background: #020617; color: #e2e8f0; font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 32px; line-height: 1.55; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  h1 {{ font-size: 1.75rem; margin-bottom: 6px; color: #f8fafc; }}
  .sub {{ color: #94a3b8; font-size: 0.92rem; margin-bottom: 24px; }}
  .card {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 20px; margin-bottom: 22px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; }}
  th {{ color: #7dd3fc; font-weight: 600; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; font-family: monospace; }}
  .pill {{ display: inline-block; background: #0369a1; color: #e0f2fe; padding: 2px 9px; border-radius: 999px; font-size: 0.8rem; font-family: monospace; }}
</style>
</head>
<body>
<div class="wrap">
  <h1><code>bpath-isis</code> v{html.escape(data['version'])} — Bare-Metal IS-IS SP Benchmark Report</h1>
  <div class="sub">
    Host: <strong>{html.escape(prov['cpu'])}</strong> ({html.escape(prov['os'])}) &middot;
    Runtime SIMD Kernel: <span class="pill">{html.escape(prov['detected_simd_kernel'])}</span> &middot;
    Threads: <code>{prov['threads']}</code> &middot;
    Python <code>{html.escape(prov['python'])}</code> / NetworkX <code>{html.escape(prov['networkx'])}</code>
  </div>

  <div class="card">
    {svg_markup}
  </div>

  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Service Provider IS-IS Workload</th>
          <th class="num">NetworkX</th>
          <th class="num">C99 4-ary Heap</th>
          <th class="num">bpath-isis (1T)</th>
          <th class="num">bpath-isis ({prov['threads']}T)</th>
          <th class="num">Speedup</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>2,500-Router 8-Slice Flex-Algo (RFC 9350)</td>
          <td class="num">{fa['networkx_ms']:.2f} ms</td>
          <td class="num">—</td>
          <td class="num">{fa['bpath_isis_1t_ms']:.3f} ms</td>
          <td class="num">{fa['bpath_isis_mt_ms']:.3f} ms</td>
          <td class="num"><strong>{fa['speedup_mt_vs_nx']:.1f}x</strong></td>
        </tr>
        <tr>
          <td>500-Router Full TI-LFA Node Audit ({tl['protected_pairs']:,} pairs, MSD viol: {tl['msd_violations']})</td>
          <td class="num">{tl['networkx_projected_ms']:.1f} ms*</td>
          <td class="num">{tl['c99_heap_1t_ms']:.2f} ms</td>
          <td class="num">{tl['bpath_isis_1t_ms']:.2f} ms</td>
          <td class="num">{tl['bpath_isis_mt_ms']:.2f} ms</td>
          <td class="num"><strong>{tl['speedup_mt_vs_nx']:.1f}x</strong> ({tl['speedup_1t_vs_heap']:.2f}x vs Heap)</td>
        </tr>
        <tr>
          <td>80-Router Full N-2 Failure Matrix ({n2['scenarios']:,} states &times; {n2['demands']} demands)</td>
          <td class="num">{n2['networkx_projected_ms']:.1f} ms*</td>
          <td class="num">—</td>
          <td class="num">{n2['bpath_isis_1t_ms']:.2f} ms</td>
          <td class="num">{n2['bpath_isis_mt_ms']:.2f} ms</td>
          <td class="num"><strong>{n2['speedup_mt_vs_nx']:.1f}x</strong></td>
        </tr>
        <tr>
          <td>10,000-Router Hyperscale ECMP SPF ({hs['directed_links']:,} links)</td>
          <td class="num">{hs['networkx_spf_ms']:.2f} ms</td>
          <td class="num">{hs['c99_heap_spf_ms']:.3f} ms</td>
          <td class="num">{hs['bpath_isis_spf_ms']:.3f} ms</td>
          <td class="num">—</td>
          <td class="num"><strong>{hs['speedup_vs_nx']:.1f}x</strong> ({hs['speedup_vs_heap']:.2f}x vs Heap)</td>
        </tr>
      </tbody>
    </table>
    <p class="sub" style="margin:12px 0 0 0;">*NetworkX full-network TI-LFA and N-2 sweeps projected linearly from verified subsets; every shortest-path distance and ECMP utilization asserted exact.</p>
  </div>
</div>
</body>
</html>
"""
    out_html.write_text(doc, encoding="utf-8")
    print(f"Rendered zero-CDN report: {out_html}")


if __name__ == "__main__":
    main()
