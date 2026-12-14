"""Real SQLite-backed charts, date filters and CSV reports."""
from __future__ import annotations
import streamlit as st
import plotly.graph_objects as go
from database import db_operations
from frontend import components
from frontend.data import history_frame,csv_export,daily_counts,risk_bands
from frontend.theme import CLASS_COLORS,TYPE_COLORS,COLORS,style_chart

_CONFIG={"displayModeBar":False,"responsive":True}

def distribution(frame,key="distribution"):
    counts=frame["classification"].value_counts()
    labels=[c for c in CLASS_COLORS if counts.get(c,0)>0]
    if not labels:
        components.empty_state("No classified scans", "Completed detections will populate this chart.")
        return
    fig=go.Figure(go.Pie(labels=labels,values=[int(counts[c]) for c in labels],hole=.75,sort=False,textinfo="none",marker=dict(colors=[CLASS_COLORS[c] for c in labels]),hovertemplate="%{label}: %{value} (%{percent})<extra></extra>"))
    fig.update_layout(annotations=[dict(text=f'<b>{sum(int(counts[c]) for c in labels)}</b><br>classified scans',x=.5,y=.5,showarrow=False,font=dict(size=17,color=COLORS["text"]))])
    st.plotly_chart(style_chart(fig),width="stretch",config=_CONFIG,key=key)

def type_distribution(frame,key="type_distribution"):
    counts=frame["input_type"].value_counts()
    labels=[t for t in TYPE_COLORS if counts.get(t,0)>0]
    fig=go.Figure(go.Bar(x=[int(counts[t]) for t in labels],y=[t.title() for t in labels],orientation="h",marker_color=[TYPE_COLORS[t] for t in labels],hovertemplate="%{y}: %{x} scans<extra></extra>",text=[int(counts[t]) for t in labels],textposition="outside"))
    fig.update_layout(showlegend=False);fig.update_xaxes(dtick=1 if len(frame)<10 else None)
    st.plotly_chart(style_chart(fig,250),width="stretch",config=_CONFIG,key=key)

def risk_distribution(frame,key="risk_distribution"):
    bands=risk_bands(frame)
    fig=go.Figure(go.Bar(x=["0–29","30–69","70–100"],y=[n for _,n in bands],marker_color=[CLASS_COLORS[label] for label,_ in bands],hovertemplate="Risk %{x}: %{y} scans<extra></extra>"))
    fig.update_layout(showlegend=False);fig.update_yaxes(dtick=1 if len(frame)<10 else None)
    st.plotly_chart(style_chart(fig,250),width="stretch",config=_CONFIG,key=key)

def trend(frame,key="trend"):
    daily=daily_counts(frame)
    if len(daily)<2:
        components.empty_state("A little more history is needed", "Detection trends appear after scans on at least two different days.","activity")
        if not daily.empty:
            st.caption(f'{daily.iloc[0]["date"]}: {int(daily.iloc[0]["scans"])} recorded scan(s).')
        return
    fig=go.Figure(go.Scatter(x=daily["date"],y=daily["scans"],mode="lines+markers",line=dict(color=COLORS["cyan"],width=2),marker=dict(size=6),hovertemplate="%{x}: %{y} scans<extra></extra>"))
    fig.update_layout(showlegend=False);fig.update_yaxes(rangemode="tozero",dtick=1 if len(frame)<10 else None)
    st.plotly_chart(style_chart(fig,270),width="stretch",config=_CONFIG,key=key)

def render():
    components.page_header("Analytics & reports","Evidence-backed detection trends and risk distribution across your scan history.","SECURITY INSIGHTS")
    a,b=st.columns(2)
    date_from=a.date_input("From date",value=None,key="analytics_from")
    date_to=b.date_input("To date",value=None,key="analytics_to")
    if date_from and date_to and date_from>date_to:
        st.error("The start date must be on or before the end date.");return
    try:
        rows=db_operations.get_history(date_from=str(date_from) if date_from else None,date_to=str(date_to) if date_to else None,limit=-1)
    except Exception as exc:
        st.error(f"Could not retrieve scan records: {exc}");return
    if not rows:
        components.empty_state("No scans in this period","Choose another date range or run a new analysis.","activity");return
    frame=history_frame(rows);counts=frame["classification"].value_counts()
    stats={"total":len(rows),"safe":int(counts.get("Safe",0)),"suspicious":int(counts.get("Suspicious",0)),"malicious":int(counts.get("Malicious",0))}
    components.statistics(stats,interactive=False)
    cols=st.columns(3)
    for col,label in zip(cols,CLASS_COLORS):
        col.metric(f"{label} percentage",f'{counts.get(label,0)/len(rows)*100:.1f}%')
    left,right=st.columns(2)
    with left:
        components.section("Detection distribution");distribution(frame,"analytics_class")
    with right:
        components.section("Input-type distribution");type_distribution(frame,"analytics_type")
    left,right=st.columns(2)
    with left:
        components.section("Daily scanning activity");trend(frame,"analytics_trend")
    with right:
        components.section("Risk-score distribution");risk_distribution(frame,"analytics_risk")
    components.section("Export report",f"{len(rows):,} matching records · CSV")
    st.download_button("Export scan records",data=csv_export(rows),file_name="ScamShield-scan-report.csv",mime="text/csv",icon=":material/download:",key="analytics_csv")
    st.caption("The export contains the same records as the selected date range. No synthetic statistics are added.")
