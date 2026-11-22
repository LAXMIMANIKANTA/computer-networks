import ipaddress
from datetime import datetime
import random

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Network Security & Firewall Monitor", page_icon="🛡️", layout="wide")

DEFAULT_RULES = pd.DataFrame([
    {"Source IP / Network": "192.168.1.0/24", "Port": 80, "Protocol": "TCP", "Action": "ALLOW"},
    {"Source IP / Network": "192.168.1.0/24", "Port": 443, "Protocol": "TCP", "Action": "ALLOW"},
    {"Source IP / Network": "0.0.0.0/0", "Port": 53, "Protocol": "UDP", "Action": "ALLOW"},
    {"Source IP / Network": "10.0.0.0/8", "Port": 22, "Protocol": "TCP", "Action": "BLOCK"},
])

def ip_matches(source_ip, network_text):
    try:
        return ipaddress.ip_address(source_ip) in ipaddress.ip_network(str(network_text), strict=False)
    except ValueError:
        return source_ip == str(network_text).strip()

def evaluate_packet(packet, rules):
    for _, rule in rules.iterrows():
        if (ip_matches(packet["Source IP"], rule["Source IP / Network"])
            and int(packet["Port"]) == int(rule["Port"])
            and packet["Protocol"] == str(rule["Protocol"]).upper()):
            return str(rule["Action"]).upper(), f"Matched rule: {rule['Source IP / Network']} / {rule['Port']} / {rule['Protocol']}"
    return "BLOCK", "No matching rule (default deny)"

def make_packet(source, dest, port, protocol, direction):
    return {
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Source IP": source,
        "Destination IP": dest,
        "Port": int(port),
        "Protocol": protocol,
        "Direction": direction,
    }

def simulate_packets(count=50):
    packets = []
    normal_sources = ["192.168.1.10", "192.168.1.25", "192.168.1.80", "172.16.0.5"]
    suspicious = "203.0.113.77"
    for i in range(count):
        if i % 10 in (0, 1, 2, 3):
            packets.append(make_packet(suspicious, "192.168.1.100", random.choice([22, 23, 3389, 8080]), "TCP", "INCOMING"))
        else:
            src = random.choice(normal_sources)
            port, proto = random.choice([(80, "TCP"), (443, "TCP"), (53, "UDP"), (22, "TCP"), (123, "UDP")])
            packets.append(make_packet(src, "192.168.1.100", port, proto, random.choice(["INCOMING", "OUTGOING"])))
    return packets

def process_packets(packets, rules, existing):
    rows = []
    for packet in packets:
        status, reason = evaluate_packet(packet, rules)
        rows.append({**packet, "Access Status": status, "Firewall Decision": reason})
    combined = pd.concat([existing, pd.DataFrame(rows)], ignore_index=True) if not existing.empty else pd.DataFrame(rows)
    if not combined.empty:
        blocked_counts = combined[combined["Access Status"] == "BLOCKED"]["Source IP"].value_counts()
        combined["Suspicious Activity"] = combined.apply(
            lambda r: "Repeated blocked attempts" if r["Access Status"] == "BLOCKED" and blocked_counts.get(r["Source IP"], 0) >= 3 else "None",
            axis=1
        )
        combined["Security Alert"] = combined["Suspicious Activity"].apply(
            lambda x: "HIGH: Possible scan / DoS pattern" if x != "None" else "No alert"
        )
    return combined

if "rules" not in st.session_state:
    st.session_state.rules = DEFAULT_RULES.copy()
if "logs" not in st.session_state:
    st.session_state.logs = pd.DataFrame()
if "manual_result" not in st.session_state:
    st.session_state.manual_result = None

st.title("🛡️ Network Security and Firewall Monitoring System")
st.caption("Educational packet-filtering simulation • All traffic is simulated; no real network packets are captured.")

with st.sidebar:
    st.header("Simulation controls")
    packet_count = st.slider("Packets to generate", 10, 200, 50, 10)
    if st.button("▶ Simulate Network Traffic", use_container_width=True, type="primary"):
        new_packets = simulate_packets(packet_count)
        st.session_state.logs = process_packets(new_packets, st.session_state.rules, st.session_state.logs)
        st.success(f"Generated and evaluated {packet_count} simulated packets.")
    if st.button("Clear traffic logs", use_container_width=True):
        st.session_state.logs = pd.DataFrame()
        st.session_state.manual_result = None

st.subheader("1. Firewall rule configuration")
st.write("Edit the rules below. The first matching rule is applied. Traffic with no matching rule is blocked (default-deny policy).")
edited_rules = st.data_editor(
    st.session_state.rules,
    num_rows="dynamic",
    use_container_width=True,
    key="rules_editor",
    column_config={
        "Source IP / Network": st.column_config.TextColumn("Source IP / Network", help="Example: 192.168.1.10 or 192.168.1.0/24"),
        "Port": st.column_config.NumberColumn("Port", min_value=1, max_value=65535, step=1),
        "Protocol": st.column_config.SelectboxColumn("Protocol", options=["TCP", "UDP"]),
        "Action": st.column_config.SelectboxColumn("Action", options=["ALLOW", "BLOCK"]),
    },
)
st.session_state.rules = edited_rules

st.subheader("2. Test an individual packet")
with st.form("packet_test"):
    c1, c2, c3, c4 = st.columns(4)
    src = c1.text_input("Source IP", "192.168.1.10")
    dst = c2.text_input("Destination IP", "192.168.1.100")
    port = c3.number_input("Port", min_value=1, max_value=65535, value=443)
    protocol = c4.selectbox("Protocol", ["TCP", "UDP"])
    direction = st.selectbox("Traffic direction", ["INCOMING", "OUTGOING"])
    test = st.form_submit_button("Check packet against firewall")
    if test:
        packet = make_packet(src, dst, port, protocol, direction)
        status, reason = evaluate_packet(packet, st.session_state.rules)
        st.session_state.manual_result = {**packet, "Access Status": status, "Firewall Decision": reason}

if st.session_state.manual_result:
    result = st.session_state.manual_result
    if result["Access Status"] == "ALLOW":
        st.success(f"ALLOWED — {result['Firewall Decision']}")
    else:
        st.error(f"BLOCKED — {result['Firewall Decision']}")

st.subheader("3. Network traffic dashboard")
logs = st.session_state.logs
if logs.empty:
    st.info("No simulated traffic yet. Select **Simulate Network Traffic** in the sidebar to generate packets and populate the dashboard.")
else:
    total = len(logs)
    allowed = int((logs["Access Status"] == "ALLOW").sum())
    blocked = int((logs["Access Status"] == "BLOCK").sum())
    alerts = int((logs["Security Alert"] != "No alert").sum())
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total packets", total)
    m2.metric("Allowed", allowed)
    m3.metric("Blocked", blocked)
    m4.metric("Security alerts", alerts)

    left, right = st.columns(2)
    with left:
        st.markdown("**Access status distribution**")
        st.bar_chart(logs["Access Status"].value_counts())
    with right:
        st.markdown("**Traffic by protocol**")
        st.bar_chart(logs["Protocol"].value_counts())

    st.markdown("**Suspicious source IP addresses**")
    suspicious_rows = logs[logs["Security Alert"] != "No alert"]
    if suspicious_rows.empty:
        st.write("No repeated blocked-source pattern detected yet.")
    else:
        st.dataframe(suspicious_rows[["Source IP", "Port", "Protocol", "Access Status", "Suspicious Activity", "Security Alert"]].tail(20), use_container_width=True)

    st.markdown("**Security event log**")
    status_filter = st.multiselect("Filter by access status", ["ALLOW", "BLOCK"], default=["ALLOW", "BLOCK"])
    filtered = logs[logs["Access Status"].isin(status_filter)]
    st.dataframe(filtered.iloc[::-1], use_container_width=True, hide_index=True)
    st.download_button(
        "⬇ Download security log (CSV)",
        data=logs.to_csv(index=False).encode("utf-8"),
        file_name="network_security_log.csv",
        mime="text/csv",
    )

st.divider()
st.caption("Assignment concepts demonstrated: packet filtering, IP/port/protocol rules, access control, default-deny policy, suspicious-activity detection, security alerts and audit logging.")
