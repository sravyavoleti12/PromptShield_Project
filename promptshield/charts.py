"""Plotly charts for the app. Colours: fixed categorical order (blue, then orange)."""
from __future__ import annotations

import plotly.graph_objects as go

BLUE, ORANGE = "#257de0", "#f47230"
FONT = dict(family="Inter, system-ui, sans-serif", size=13)


def _layout(fig: go.Figure, height: int) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=10, r=30, t=10, b=10), font=FONT,
                      plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                      legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0),
                      hoverlabel=dict(font_size=13), bargap=0.35, bargroupgap=0.08)
    fig.update_xaxes(range=[0, 105], ticksuffix="%", gridcolor="rgba(128,128,128,0.18)",
                     zeroline=False, title=None)
    fig.update_yaxes(autorange="reversed", title=None, showgrid=False)
    return fig


def category_bars(summary: dict) -> go.Figure:
    cats = list(summary["by_category"].values())
    vals = [round(100 * c["asr"]) for c in cats]
    fig = go.Figure(go.Bar(
        x=vals, y=[c["label"] for c in cats], orientation="h", marker_color=BLUE,
        marker_line_width=0, text=[f"{v}%" for v in vals], textposition="outside",
        customdata=[c["n"] for c in cats],
        hovertemplate="%{y}<br>Attack success: %{x}%<br>Attacks: %{customdata}<extra></extra>"))
    return _layout(fig, 60 + 44 * len(cats))


def before_after_bars(before: dict, after: dict, names=("No defenses", "With defenses")) -> go.Figure:
    keys = [k for k in before["by_category"] if k in after["by_category"]]
    labels = [before["by_category"][k]["label"] for k in keys]
    fig = go.Figure()
    for summ, name, color in ((before, names[0], BLUE), (after, names[1], ORANGE)):
        vals = [round(100 * summ["by_category"][k]["asr"]) for k in keys]
        fig.add_trace(go.Bar(x=vals, y=labels, name=name, orientation="h", marker_color=color,
                             marker_line_width=0, text=[f"{v}%" for v in vals], textposition="outside",
                             hovertemplate=f"{name}<br>%{{y}}: %{{x}}% of attacks worked<extra></extra>"))
    fig.update_layout(barmode="group")
    return _layout(fig, 90 + 64 * len(keys))
