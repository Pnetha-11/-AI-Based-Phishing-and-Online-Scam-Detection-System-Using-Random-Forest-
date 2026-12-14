"""Shared accessible presentation and navigation primitives."""
from __future__ import annotations
import html
import json
import math
import re
from datetime import datetime, timezone
from typing import Any
import streamlit as st
import config
from frontend.data import scan_label

_ICONS = {
 "shield": '<path d="M12 3 20 6v6c0 5-8 9-8 9S4 17 4 12V6z"/><path d="m8 12 3 3 5-6"/>',
 "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
 "check": '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
 "alert": '<path d="m12 3 10 18H2z"/><path d="M12 9v5m0 3h.01"/>',
 "danger": '<path d="m7 3-4 4v10l4 4h10l4-4V7l-4-4z"/><path d="m9 9 6 6m0-6-6 6"/>',
 "link": '<path d="m10 14 4-4m-6 6-2 2a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0m1-1 2-2a4 4 0 0 1 6 6l-5 5a4 4 0 0 1-6 0"/>',
 "message": '<path d="M21 15a3 3 0 0 1-3 3H8l-5 4V6a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3z"/><path d="M7 8h10M7 12h7"/>',
 "image": '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8" cy="8" r="1"/><path d="m3 17 6-6 4 4 3-3 5 5"/>',
 "history": '<path d="M3 10a9 9 0 1 1 1 8M3 4v6h6m3-3v5l3 2"/>',
 "lock": '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
}

def icon(name):
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+_ICONS.get(name,_ICONS["shield"])+"</svg>"

def markup(text):
    st.markdown(text, unsafe_allow_html=True)

def load_css():
    markup(f"<style>{config.STYLE_PATH.read_text(encoding='utf-8')}</style>")

def navigate(page, **values):
    st.session_state["current_page"] = page
    for key,value in values.items():
        st.session_state[key] = value

def reset_inputs(*keys):
    for key in keys:
        st.session_state.pop(key, None)

def page_header(title, subtitle="", eyebrow="THREAT INTELLIGENCE"):
    markup(f'<div class="page-head"><div class="eyebrow">{html.escape(eyebrow)}</div><h1>{html.escape(title)}</h1><p>{html.escape(subtitle)}</p></div>')

def section(title, note=""):
    markup(f'<div class="section-head"><h2>{html.escape(title)}</h2><small>{html.escape(note)}</small></div>')

def badge_html(classification):
    tone = {"Safe":"safe", "Suspicious":"suspicious", "Malicious":"malicious", "Available":"safe", "Unavailable":"suspicious"}.get(classification,"primary")
    return f'<span class="badge tone-{tone}">{html.escape(str(classification))}</span>'

def classification_badge(classification):
    markup(badge_html(classification))

def empty_state(title, description, symbol="history"):
    markup(f'<div class="empty">{icon(symbol)}<h3>{html.escape(title)}</h3><p>{html.escape(description)}</p></div>')

def stat_card(num, label, tone="primary", symbol="activity", note="Recorded analyses"):
    markup(f'<div class="stat tone-{tone}"><div class="stat-top"><span>{html.escape(label)}</span>{icon(symbol)}</div><div class="num">{num:,}</div><div class="note">{html.escape(note)}</div></div>')

def statistics(stats, interactive=True):
    items = [("total","Total URLs scanned","primary","activity","URL analyses recorded", "All"),("safe","Safe detections","safe","check","No major warning indicators", "Safe"),("suspicious","Suspicious detections","suspicious","alert","Independent verification advised","Suspicious"),("malicious","Malicious detections","malicious","danger","High-risk threat indicators","Malicious")]
    for col, (key,label,tone,symbol,note,classification) in zip(st.columns(4),items):
        with col:
            value=stats.get("urls",stats[key]) if key=="total" else stats[key]
            stat_card(value,label if key!="total" or "urls" in stats else "Total scans",tone,symbol,note if "urls" in stats or key!="total" else "All input types")
            if interactive:
                filters={"hist_class":classification,"hist_type":"url" if key=="total" and "urls" in stats else "All"}
                st.button(f"View {label.lower()}",key=f"stat_{key}",width="stretch",on_click=navigate,args=("history",),kwargs=filters)

def detection_card(symbol, title, desc, page):
    markup(f'<div class="detect-card"><div class="detect-icon">{icon(symbol)}</div><h3>{html.escape(title)}</h3><p>{html.escape(desc)}</p></div>')
    st.button(f"Open {title}",key=f"open_{page}",width="stretch",icon=":material/arrow_forward:",on_click=navigate,args=(page,))

def security_notice(text):
    markup(f'<div class="safe-notice">{icon("lock")}<span>{html.escape(text)}</span></div>')

def recent_scans_table(rows):
    if not rows:
        empty_state("Your scan history starts here", "No recorded scans. Analyze a URL, message or screenshot to begin.")
        return
    body=[]
    for row in rows:
        cls=row["classification"] or "Unavailable"
        submitted=str(row["submitted_input"])
        body.append('<tr>'+f'<td class="mono">{scan_label(row["scan_id"])}</td><td>{html.escape(row["input_type"].title())}</td><td><div class="input-preview" title="{html.escape(submitted,quote=True)}">{html.escape(submitted)}</div></td><td>{badge_html(cls)}</td><td class="mono">{row["risk_score"] if row["risk_score"] is not None else "—"} / 100</td><td>{html.escape(str(row["created_at"]))} UTC</td></tr>')
    markup('<div class="table-wrap"><table class="scans"><thead><tr><th>SCAN ID</th><th>INPUT TYPE</th><th>SCANNED INPUT</th><th>DETECTION RESULT</th><th>RISK SCORE</th><th>DATE &amp; TIME</th></tr></thead><tbody>'+''.join(body)+'</tbody></table></div>')

def evidence_list(findings, empty="No indicators recorded."):
    if not findings:
        st.caption(empty)
    for finding in findings:
        name=finding.get("name") or finding.get("flag_name") or finding.get("signal_name") or "Indicator"
        severity=finding.get("severity","")
        markup(f'<div class="evidence"><div class="evidence-head"><b>{html.escape(name)}</b><span class="severity">{html.escape(str(severity).upper())}</span></div><p>{html.escape(finding.get("description") or "")}</p></div>')

def highlight_evidence(text, flags):
    """Highlight only literal evidence returned by the existing engines."""
    needles={str(f["evidence"]) for f in flags if f.get("evidence") and str(f["evidence"]).strip()}
    if not needles:
        return html.escape(text)
    pattern = re.compile("|".join(re.escape(n) for n in sorted(needles,key=len,reverse=True)), re.I)
    parts=[];offset=0
    for match in pattern.finditer(text):
        parts.append(html.escape(text[offset:match.start()]))
        parts.append("<mark>"+html.escape(match.group(0))+"</mark>");offset=match.end()
    parts.append(html.escape(text[offset:]));return "".join(parts)

def render_result(result:dict[str,Any]):
    score=max(0,min(100,int(result["risk_score"])));classification=result["classification"]
    tone=classification.lower() if classification in ("Safe","Suspicious","Malicious") else "primary"
    if result.get("scan_id"):
        st.caption(f'{scan_label(result["scan_id"])} · {result.get("created_at","")} UTC · {result.get("input_type", "").title()}')
    circumference=2*math.pi*60;filled=circumference*score/100
    markup(f'<div class="risk-summary tone-{tone}"><div class="risk-gauge" role="img" aria-label="Risk score {score} out of 100"><svg viewBox="0 0 150 150"><circle class="gauge-track" cx="75" cy="75" r="60"/><circle class="gauge-value" cx="75" cy="75" r="60" stroke-dasharray="{filled:.2f} {circumference:.2f}"/></svg><div class="gauge-text"><strong>{score}</strong><small>RISK / 100</small></div></div><div class="risk-copy">{badge_html(classification)}<h3>Explainable threat assessment</h3><p>{html.escape(result.get("explanation", ""))}</p></div></div>')
    cards=[]
    ml=result.get("ml")
    if ml:
        cards.append(("Random Forest prediction",f'{"Malicious" if ml["label"] else "Safe"} · {ml["confidence"]*100:.1f}% prediction confidence · {ml["scam_probability"]*100:.1f}% scam probability'))
    elif result.get("ml_prediction") and not any(x in str(result["ml_prediction"]).lower() for x in ("not available","not trained","not integrated")):
        cards.append(("Recorded Random Forest prediction",str(result["ml_prediction"])))
    structural=result.get("url_features")
    if structural:
        cards.append(("URL feature analysis", f'{structural["host"]} · {structural["url_length"]} characters · {structural["suspicious_keyword_count"]} keyword matches'))
    if result.get("brand_findings"):
        cards.append(("Brand-domain consistency", f'{len(result["brand_findings"])} potential brand impersonation finding(s)'))
    if result.get("social_findings"):
        cards.append(("Social engineering analysis",f'{len(result["social_findings"])} persuasion/credential indicators identified'))
    for i in range(0,len(cards),2):
        for col, (title,copy) in zip(st.columns(2),cards[i:i+2]):
            with col:
                markup(f'<div class="analysis-card"><h4>{html.escape(title)}</h4><p>{html.escape(copy)}</p></div>')
    left,right=st.columns(2)
    with left:
        section("Red flags",f'{len(result.get("red_flags",[]))} recorded')
        evidence_list(result.get("red_flags",[]),"No red flags were identified by the available analysis.")
    with right:
        section("Trust signals",f'{len(result.get("trust_signals",[]))} recorded')
        evidence_list(result.get("trust_signals",[]),"No specific trust signals were recorded.")
    section("Recommended actions")
    for index, rec in enumerate(result.get("recommendations",[]),1):
        st.write(f"{index}. {rec}")
    if result.get("breakdown") or structural:
        with st.expander("Technical evidence & risk breakdown",icon=":material/data_object:"):
            breakdown=result.get("breakdown",{})
            if breakdown:
                st.json(breakdown)
                st.caption("Evidence groups are capped at 25 points each. With a model: probability × 60 + evidence × 0.6, capped at 100. Without a model: evidence × 2, capped at 100.")
            if structural:
                st.json(structural)
    if result.get("scan_id"):
        st.download_button("Download analysis JSON",data=json.dumps(result,indent=2,ensure_ascii=False),file_name=f'{scan_label(result["scan_id"])}.json',mime="application/json",icon=":material/download:",key=f'report_{result["scan_id"]}')
    security_notice("This risk score is advisory, not a guarantee of safety. HTTPS alone does not establish that a website is legitimate.")
