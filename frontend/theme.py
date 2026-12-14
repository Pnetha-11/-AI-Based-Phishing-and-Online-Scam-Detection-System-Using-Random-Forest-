"""Chart-only semantic palette, matching the light CSS design roles."""
COLORS = {
    "primary": "#316CE8", "cyan": "#4884EE", "purple": "#23958D",
    "safe": "#20865C", "suspicious": "#A77716", "malicious": "#DD454E",
    "text": "#1E2D49", "muted": "#718096", "border": "#E5EAF1",
    "background": "#F7F9FC", "surface": "#FFFFFF", "transparent": "rgba(0,0,0,0)",
}
CLASS_COLORS = {"Safe": COLORS["safe"], "Suspicious": COLORS["suspicious"], "Malicious": COLORS["malicious"]}
TYPE_COLORS = {"url": COLORS["primary"], "message": COLORS["cyan"], "image": COLORS["purple"]}

def style_chart(fig, height=280):
    fig.update_layout(
        height=height, paper_bgcolor=COLORS["transparent"], plot_bgcolor=COLORS["transparent"],
        font=dict(family="Segoe UI, Arial, sans-serif", size=12, color=COLORS["muted"]),
        margin=dict(l=12, r=12, t=22, b=12),
        legend=dict(orientation="h", y=-0.14, x=0, font=dict(size=11)),
        hoverlabel=dict(bgcolor=COLORS["surface"], font_color=COLORS["text"]),
    )
    fig.update_xaxes(gridcolor=COLORS["border"], zeroline=False, automargin=True)
    fig.update_yaxes(gridcolor=COLORS["border"], zeroline=False, automargin=True)
    return fig
