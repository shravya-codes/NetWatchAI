import streamlit as st
import joblib
import numpy as np
import time
import base64
import random
import plotly.graph_objects as go
import plotly.express as px
from pathlib import Path
from datetime import datetime
import pandas as pd

model = joblib.load('netwatchai_model.pkl')
le_protocol = joblib.load('le_protocol.pkl')
le_service = joblib.load('le_service.pkl')
le_attack = joblib.load('le_attack.pkl')
feature_names = joblib.load('feature_names.pkl')

def get_base64_image(image_path):
    try:
        with open(image_path, "rb") as f:
            data = f.read()
        ext = Path(image_path).suffix.replace('.', '')
        if ext == 'jpg':
            ext = 'jpeg'
        return f"data:image/{ext};base64,{base64.b64encode(data).decode()}"
    except:
        return None

normal_img = get_base64_image('normal.jpeg')
probe_img = get_base64_image('probe.jpeg')
r2l_img = get_base64_image('r2L.jpeg')
dos_img = get_base64_image('dos.jpeg')
u2r_img = get_base64_image('u2r.jpg')

if 'scan_history' not in st.session_state:
    st.session_state.scan_history = []
if 'attack_counts' not in st.session_state:
    st.session_state.attack_counts = {'normal': 0, 'DoS': 0, 'Probe': 0, 'R2L': 0, 'U2R': 0}

ATTACK_SCENARIOS = {
    'Normal Traffic': {
        'duration': 10, 'protocol_type': 'tcp', 'service': 'http',
        'src_bytes': 1000, 'dst_bytes': 2000, 'land': 0,
        'wrong_fragment': 0, 'urgent': 0, 'hot': 0,
        'num_failed_logins': 0, 'logged_in': 1, 'num_compromised': 0,
        'count': 10, 'srv_count': 10, 'serror_rate': 0.0,
        'rerror_rate': 0.0, 'same_srv_rate': 1.0, 'diff_srv_rate': 0.0,
        'dst_host_count': 100, 'dst_host_srv_count': 100
    },
    'DoS Attack': {
        'duration': 0, 'protocol_type': 'udp', 'service': 'http',
        'src_bytes': 50, 'dst_bytes': 0, 'land': 1,
        'wrong_fragment': 2, 'urgent': 0, 'hot': 0,
        'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
        'count': 450, 'srv_count': 450, 'serror_rate': 1.0,
        'rerror_rate': 0.0, 'same_srv_rate': 1.0, 'diff_srv_rate': 0.0,
        'dst_host_count': 250, 'dst_host_srv_count': 250
    },
    'Probe Attack': {
        'duration': 5, 'protocol_type': 'icmp', 'service': 'dns',
        'src_bytes': 200, 'dst_bytes': 200, 'land': 0,
        'wrong_fragment': 0, 'urgent': 0, 'hot': 1,
        'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
        'count': 150, 'srv_count': 20, 'serror_rate': 0.0,
        'rerror_rate': 0.8, 'same_srv_rate': 0.1, 'diff_srv_rate': 0.7,
        'dst_host_count': 200, 'dst_host_srv_count': 20
    },
    'R2L Attack': {
        'duration': 100, 'protocol_type': 'tcp', 'service': 'ftp',
        'src_bytes': 8000, 'dst_bytes': 500, 'land': 0,
        'wrong_fragment': 0, 'urgent': 0, 'hot': 5,
        'num_failed_logins': 3, 'logged_in': 1, 'num_compromised': 2,
        'count': 10, 'srv_count': 10, 'serror_rate': 0.0,
        'rerror_rate': 0.0, 'same_srv_rate': 0.8, 'diff_srv_rate': 0.1,
        'dst_host_count': 50, 'dst_host_srv_count': 30
    },
    'U2R Attack': {
        'duration': 50, 'protocol_type': 'tcp', 'service': 'ssh',
        'src_bytes': 2000, 'dst_bytes': 1500, 'land': 0,
        'wrong_fragment': 0, 'urgent': 2, 'hot': 20,
        'num_failed_logins': 1, 'logged_in': 1, 'num_compromised': 5,
        'count': 5, 'srv_count': 5, 'serror_rate': 0.0,
        'rerror_rate': 0.0, 'same_srv_rate': 0.8, 'diff_srv_rate': 0.1,
        'dst_host_count': 20, 'dst_host_srv_count': 10
    }
}

ATTACK_INFO = {
    'normal': {
        'color': '#00ff41',
        'title': '✅ ALL CLEAR',
        'subtitle': 'NORMAL TRAFFIC DETECTED',
        'desc': 'No malicious activity. System is safe. Chill.',
        'threat_level': 'NONE',
        'threat_score': 2,
        'what_is': 'Normal network traffic — regular communication between systems.',
        'how_to_defend': 'Keep monitoring. Maintain firewall rules. Update systems regularly.',
        'css_class': 'result-normal',
        'img': None
    },
    'Probe': {
        'color': '#ffff00',
        'title': '👀 PROBE DETECTED',
        'subtitle': 'SOMEONE IS SNOOPING AROUND',
        'desc': 'Network scanning detected. Someone is mapping your network.',
        'threat_level': 'LOW-MEDIUM',
        'threat_score': 35,
        'what_is': 'Probe attacks scan the network to find vulnerabilities before launching a bigger attack.',
        'how_to_defend': 'Enable port scan detection. Block suspicious IPs. Review firewall rules.',
        'css_class': 'result-probe',
        'img': None
    },
    'R2L': {
        'color': '#ff8800',
        'title': '🔓 R2L ATTACK',
        'subtitle': 'UNAUTHORIZED ACCESS ATTEMPT',
        'desc': 'Remote to Local attack. Someone is trying to break in from outside.',
        'threat_level': 'HIGH',
        'threat_score': 65,
        'what_is': 'R2L attacks try to gain local access to a machine from a remote location without an account.',
        'how_to_defend': 'Enable multi-factor authentication. Monitor failed login attempts. Block brute force IPs.',
        'css_class': 'result-r2l',
        'img': None
    },
    'DoS': {
        'color': '#ff0000',
        'title': '🚨 DoS ATTACK',
        'subtitle': 'NETWORK IS UNDER ATTACK',
        'desc': 'Denial of Service detected. System is being flooded!',
        'threat_level': 'CRITICAL',
        'threat_score': 85,
        'what_is': 'DoS attacks flood the network with traffic to make services unavailable to legitimate users.',
        'how_to_defend': 'Enable rate limiting. Use DDoS protection. Contact ISP for traffic filtering.',
        'css_class': 'result-dos',
        'img': None
    },
    'U2R': {
        'color': '#ff0000',
        'title': '💀 U2R ATTACK',
        'subtitle': 'CRITICAL — ROOT ACCESS BREACH',
        'desc': 'User to Root attack. Full system compromise. WE ARE COOKED.',
        'threat_level': 'CATASTROPHIC',
        'threat_score': 99,
        'what_is': 'U2R attacks exploit vulnerabilities to gain root/admin access from a normal user account.',
        'how_to_defend': 'Immediately isolate system. Check for rootkits. Reset all credentials. Audit logs.',
        'css_class': 'result-u2r',
        'img': None
    }
}

ATTACK_INFO['normal']['img'] = normal_img
ATTACK_INFO['Probe']['img'] = probe_img
ATTACK_INFO['R2L']['img'] = r2l_img
ATTACK_INFO['DoS']['img'] = dos_img
ATTACK_INFO['U2R']['img'] = u2r_img

st.set_page_config(page_title="NetWatchAI", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap');
* { font-family: 'Share Tech Mono', monospace; }
.stApp { background-color: #0a0a0a; color: #00ff41; }
.main-title { text-align: center; font-size: 2.5em; color: #00ff41; text-shadow: 0 0 20px #00ff41; margin-bottom: 0; }
.subtitle { text-align: center; color: #008f11; font-size: 0.85em; margin: 2px 0; }
.result-normal { background: #001a00; border: 2px solid #00ff41; border-radius: 8px; padding: 15px 20px; text-align: center; box-shadow: 0 0 30px #00ff41; }
.result-probe { background: #1a1a00; border: 2px solid #ffff00; border-radius: 8px; padding: 15px 20px; text-align: center; box-shadow: 0 0 30px #ffff00; }
.result-r2l { background: #1a0a00; border: 2px solid #ff8800; border-radius: 8px; padding: 15px 20px; text-align: center; box-shadow: 0 0 30px #ff8800; }
.result-dos { background: #1a0000; border: 2px solid #ff0000; border-radius: 8px; padding: 15px 20px; text-align: center; box-shadow: 0 0 50px #ff0000; }
.result-u2r { background: #0d0000; border: 2px solid #ff0000; border-radius: 8px; padding: 15px 20px; text-align: center; box-shadow: 0 0 70px #ff0000; }
.meme-img { border-radius: 10px; max-width: 160px; max-height: 160px; object-fit: cover; margin: 8px auto; display: block; }
.stButton button { background-color: #003300 !important; color: #00ff41 !important; border: 1px solid #00ff41 !important; width: 100%; font-family: 'Share Tech Mono', monospace !important; font-size: 0.85em !important; padding: 8px !important; }
.stButton button:hover { background-color: #00ff41 !important; color: #000000 !important; }
.info-box { background: #0d0d0d; border-left: 3px solid #00ff41; padding: 8px 12px; margin: 4px 0; font-size: 0.8em; color: #00cc33; }
.defend-box { background: #0d0d0d; border-left: 3px solid #ff8800; padding: 8px 12px; margin: 4px 0; font-size: 0.8em; color: #ff8800; }
.history-box { background: #0d0d0d; border: 1px solid #003300; border-radius: 4px; padding: 6px 10px; margin: 2px 0; font-size: 0.75em; }
label { color: #00ff41 !important; }
.stTabs [data-baseweb="tab"] { color: #00ff41 !important; background-color: #0d0d0d !important; font-size: 0.85em !important; }
.stTabs [data-baseweb="tab-list"] { background-color: #0a0a0a !important; }
</style>
""", unsafe_allow_html=True)

st.markdown('<p class="main-title">🛡️ NETWATCHAI</p>', unsafe_allow_html=True)
st.markdown('<p class="subtitle">> Network Intrusion Detection System v1.0</p>', unsafe_allow_html=True)
st.markdown('<p class="subtitle">> Monitoring network traffic in real time...</p>', unsafe_allow_html=True)
st.markdown("<br>", unsafe_allow_html=True)

tab1, tab2, tab3 = st.tabs(["⚡ SCAN", "📊 DASHBOARD", "📁 BATCH SCAN"])

with tab1:
    st.markdown("#### > QUICK SIMULATE")
    sim_cols = st.columns(5)
    scenarios = list(ATTACK_SCENARIOS.keys())

    for i, col in enumerate(sim_cols):
        with col:
            if st.button(scenarios[i]):
                st.session_state.selected_scenario = scenarios[i]

    if 'selected_scenario' in st.session_state:
        scenario_data = ATTACK_SCENARIOS[st.session_state.selected_scenario]
    else:
        scenario_data = ATTACK_SCENARIOS['Normal Traffic']

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("#### > MANUAL INPUT")

    col1, col2 = st.columns(2)

    with col1:
        protocol_options = list(le_protocol.classes_)
        default_protocol = protocol_options.index(scenario_data['protocol_type']) if scenario_data['protocol_type'] in protocol_options else 0
        protocol = st.selectbox("Protocol Type", protocol_options, index=default_protocol)

        service_options = list(le_service.classes_)
        default_service = service_options.index(scenario_data['service']) if scenario_data['service'] in service_options else 0
        service = st.selectbox("Service", service_options, index=default_service)

        duration = st.number_input("Duration (seconds)", min_value=0, max_value=1000, value=scenario_data['duration'])
        src_bytes = st.number_input("Source Bytes", min_value=0, max_value=100000, value=scenario_data['src_bytes'])
        dst_bytes = st.number_input("Destination Bytes", min_value=0, max_value=100000, value=scenario_data['dst_bytes'])
        land = st.selectbox("Land Attack", [0, 1], index=scenario_data['land'])

    with col2:
        wrong_fragment = st.number_input("Wrong Fragments", min_value=0, max_value=10, value=scenario_data['wrong_fragment'])
        urgent = st.number_input("Urgent Packets", min_value=0, max_value=10, value=scenario_data['urgent'])
        hot = st.number_input("Hot Indicators", min_value=0, max_value=100, value=scenario_data['hot'])
        num_failed_logins = st.number_input("Failed Logins", min_value=0, max_value=10, value=scenario_data['num_failed_logins'])
        logged_in = st.selectbox("Logged In", [0, 1], index=scenario_data['logged_in'])
        num_compromised = st.number_input("Compromised Conditions", min_value=0, max_value=100, value=scenario_data['num_compromised'])

    col3, col4 = st.columns(2)

    with col3:
        count = st.number_input("Connection Count", min_value=0, max_value=512, value=scenario_data['count'])
        srv_count = st.number_input("Service Count", min_value=0, max_value=512, value=scenario_data['srv_count'])
        serror_rate = st.slider("SYN Error Rate", 0.0, 1.0, float(scenario_data['serror_rate']))
        rerror_rate = st.slider("REJ Error Rate", 0.0, 1.0, float(scenario_data['rerror_rate']))

    with col4:
        same_srv_rate = st.slider("Same Service Rate", 0.0, 1.0, float(scenario_data['same_srv_rate']))
        diff_srv_rate = st.slider("Diff Service Rate", 0.0, 1.0, float(scenario_data['diff_srv_rate']))
        dst_host_count = st.number_input("Dest Host Count", min_value=0, max_value=255, value=scenario_data['dst_host_count'])
        dst_host_srv_count = st.number_input("Dest Host Service Count", min_value=0, max_value=255, value=scenario_data['dst_host_srv_count'])

    st.markdown("<br>", unsafe_allow_html=True)

    if st.button("⚡ ANALYZE TRAFFIC"):
        packet_placeholder = st.empty()
        for i in range(15):
            fake_packets = " ".join([f"{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}" for _ in range(4)])
            packet_placeholder.markdown(f"<p style='color:#003300; font-size:0.75em;'>> scanning: {fake_packets}</p>", unsafe_allow_html=True)
            time.sleep(0.05)
        packet_placeholder.empty()

        protocol_encoded = le_protocol.transform([protocol])[0]
        service_encoded = le_service.transform([service])[0]

        input_data = [
            duration, protocol_encoded, service_encoded,
            src_bytes, dst_bytes, land, wrong_fragment, urgent,
            hot, num_failed_logins, logged_in, num_compromised,
            count, srv_count, serror_rate, rerror_rate,
            same_srv_rate, diff_srv_rate, dst_host_count, dst_host_srv_count
        ]

        prediction = model.predict([input_data])[0]
        attack_label = le_attack.inverse_transform([prediction])[0]
        info = ATTACK_INFO[attack_label]

        st.session_state.attack_counts[attack_label] += 1
        st.session_state.scan_history.insert(0, {
            'time': datetime.now().strftime("%H:%M:%S"),
            'protocol': protocol,
            'service': service,
            'result': attack_label,
            'threat_level': info['threat_level']
        })
        if len(st.session_state.scan_history) > 10:
            st.session_state.scan_history = st.session_state.scan_history[:10]

        result_col, gauge_col = st.columns([1, 1])

        with gauge_col:
            fig_gauge = go.Figure(go.Indicator(
                mode="gauge+number",
                value=info['threat_score'],
                title={'text': "THREAT SCORE", 'font': {'color': '#00ff41', 'family': 'Share Tech Mono', 'size': 14}},
                gauge={
                    'axis': {'range': [0, 100], 'tickcolor': '#00ff41', 'tickfont': {'color': '#00ff41'}},
                    'bar': {'color': info['color']},
                    'bgcolor': '#0a0a0a',
                    'bordercolor': info['color'],
                    'steps': [
                        {'range': [0, 30], 'color': '#001a00'},
                        {'range': [30, 60], 'color': '#1a1000'},
                        {'range': [60, 80], 'color': '#1a0500'},
                        {'range': [80, 100], 'color': '#1a0000'}
                    ],
                    'threshold': {
                        'line': {'color': info['color'], 'width': 4},
                        'thickness': 0.75,
                        'value': info['threat_score']
                    }
                },
                number={'font': {'color': info['color'], 'family': 'Share Tech Mono'}}
            ))
            fig_gauge.update_layout(
                paper_bgcolor='#0a0a0a',
                font={'color': '#00ff41'},
                height=250,
                margin=dict(l=20, r=20, t=40, b=20)
            )
            st.plotly_chart(fig_gauge, use_container_width=True)

        with result_col:
            st.markdown(f"""
            <div class="{info['css_class']}">
                <div style="font-size:2em; color:{info['color']};">{info['title']}</div>
                <div style="color:{info['color']}; margin-top:8px; font-size:1em;">{info['subtitle']}</div>
                <div style="color:{info['color']}; opacity:0.8; font-size:0.85em;">{info['desc']}</div>
                <div style="margin-top:5px; padding:3px 12px; background:#000; border-radius:4px; display:inline-block; font-size:0.85em;">
                    THREAT LEVEL: <span style="color:{info['color']}; font-weight:bold;">{info['threat_level']}</span>
                </div>
                {"<img src='" + info['img'] + "' class='meme-img'/>" if info['img'] else ""}
            </div>
            """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown(f"<div class='info-box'>🔍 WHAT IS THIS ATTACK? {info['what_is']}</div>", unsafe_allow_html=True)
        st.markdown(f"<div class='defend-box'>🛡️ HOW TO DEFEND? {info['how_to_defend']}</div>", unsafe_allow_html=True)

        if st.session_state.scan_history:
            st.markdown("<br>", unsafe_allow_html=True)
            st.markdown("#### > RECENT SCANS")
            for scan in st.session_state.scan_history:
                color = ATTACK_INFO[scan['result']]['color']
                st.markdown(f"<div class='history-box'><span style='color:#008f11;'>[{scan['time']}]</span> {scan['protocol'].upper()} / {scan['service'].upper()} → <span style='color:{color};'>{scan['result']}</span> | {scan['threat_level']}</div>", unsafe_allow_html=True)

with tab2:
    st.markdown("#### > ATTACK DISTRIBUTION DASHBOARD")

    if sum(st.session_state.attack_counts.values()) == 0:
        st.markdown("<p style='color:#008f11;'>> No scans yet. Run some scans in the SCAN tab first.</p>", unsafe_allow_html=True)
    else:
        counts = st.session_state.attack_counts
        labels = list(counts.keys())
        values = list(counts.values())
        colors_chart = ['#00ff41', '#ff0000', '#ffff00', '#ff8800', '#cc0000']

        dash_col1, dash_col2 = st.columns(2)

        with dash_col1:
            fig_pie = px.pie(
                values=values,
                names=labels,
                color_discrete_sequence=colors_chart,
                title="Attack Type Distribution"
            )
            fig_pie.update_layout(
                paper_bgcolor='#0a0a0a',
                plot_bgcolor='#0a0a0a',
                font={'color': '#00ff41', 'family': 'Share Tech Mono'},
                title_font_color='#00ff41',
                legend=dict(font=dict(color='#00ff41')),
                height=300,
                margin=dict(l=20, r=20, t=40, b=20)
            )
            fig_pie.update_traces(
                textfont_color='#000000',
                textfont_size=11
            )
            st.plotly_chart(fig_pie, use_container_width=True)

        with dash_col2:
            fig_bar = px.bar(
                x=labels,
                y=values,
                color=labels,
                color_discrete_sequence=colors_chart,
                title="Scans by Attack Type"
            )
            fig_bar.update_layout(
                paper_bgcolor='#0a0a0a',
                plot_bgcolor='#0a0a0a',
                font={'color': '#00ff41', 'family': 'Share Tech Mono'},
                title_font_color='#00ff41',
                xaxis={'gridcolor': '#003300', 'tickfont': {'color': '#00ff41'}},
                yaxis={'gridcolor': '#003300', 'tickfont': {'color': '#00ff41'}},
                legend=dict(font=dict(color='#00ff41')),
                height=300,
                margin=dict(l=20, r=20, t=40, b=20),
                showlegend=False
            )
            st.plotly_chart(fig_bar, use_container_width=True)

        total = sum(values)
        st.markdown(f"<div class='info-box'>> Total scans: {total} | Most detected: {max(counts, key=counts.get)}</div>", unsafe_allow_html=True)

with tab3:
    st.markdown("#### > BATCH SCAN — UPLOAD CSV")
    st.markdown("<p style='color:#008f11; font-size:0.85em;'>> Upload a CSV file with network traffic data to scan multiple connections at once.</p>", unsafe_allow_html=True)

    sample_data = pd.DataFrame(ATTACK_SCENARIOS).T.reset_index()
    sample_data.columns = ['scenario'] + list(ATTACK_SCENARIOS['Normal Traffic'].keys())

    csv_download = sample_data.to_csv(index=False)
    st.download_button(
        label="⬇ DOWNLOAD SAMPLE CSV",
        data=csv_download,
        file_name="sample_network_data.csv",
        mime="text/csv"
    )

    uploaded_file = st.file_uploader("Upload CSV", type=['csv'])

    if uploaded_file:
        df_upload = pd.read_csv(uploaded_file)
        st.markdown(f"<p style='color:#00ff41; font-size:0.85em;'>> {len(df_upload)} connections loaded. Scanning...</p>", unsafe_allow_html=True)

        results = []
        for _, row in df_upload.iterrows():
            try:
                proto = le_protocol.transform([row['protocol_type']])[0]
                svc = le_service.transform([row['service']])[0]
                input_data = [
                    row.get('duration', 0), proto, svc,
                    row.get('src_bytes', 0), row.get('dst_bytes', 0),
                    row.get('land', 0), row.get('wrong_fragment', 0),
                    row.get('urgent', 0), row.get('hot', 0),
                    row.get('num_failed_logins', 0), row.get('logged_in', 0),
                    row.get('num_compromised', 0), row.get('count', 0),
                    row.get('srv_count', 0), row.get('serror_rate', 0),
                    row.get('rerror_rate', 0), row.get('same_srv_rate', 0),
                    row.get('diff_srv_rate', 0), row.get('dst_host_count', 0),
                    row.get('dst_host_srv_count', 0)
                ]
                pred = model.predict([input_data])[0]
                label = le_attack.inverse_transform([pred])[0]
                results.append(label)
            except:
                results.append('error')

        df_upload['PREDICTION'] = results
        df_upload['THREAT_LEVEL'] = df_upload['PREDICTION'].map({
            'normal': 'NONE', 'Probe': 'LOW-MEDIUM',
            'R2L': 'HIGH', 'DoS': 'CRITICAL', 'U2R': 'CATASTROPHIC'
        })

        st.dataframe(df_upload[['protocol_type', 'service', 'PREDICTION', 'THREAT_LEVEL']], use_container_width=True)

        attack_summary = df_upload['PREDICTION'].value_counts()
        for attack, count_val in attack_summary.items():
            color = ATTACK_INFO.get(attack, {}).get('color', '#00ff41')
            st.markdown(f"<div class='history-box'><span style='color:{color};'>{attack}</span>: {count_val} connections</div>", unsafe_allow_html=True)

        csv_result = df_upload.to_csv(index=False)
        st.download_button(
            label="⬇ DOWNLOAD RESULTS CSV",
            data=csv_result,
            file_name="netwatchai_results.csv",
            mime="text/csv"
        )

st.markdown("<br><hr style='border-color:#003300;'><p style='text-align:center; color:#003300; font-size:0.8em;'>> NetWatchAI v1.0 | Network Threat Intelligence | by Shravya <3 </p>", unsafe_allow_html=True)