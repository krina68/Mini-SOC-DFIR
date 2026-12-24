import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib
import requests
import ipaddress
import sqlite3
import uuid
import logging
from datetime import datetime, timezone
import time

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR
from scapy.layers.inet6 import _ICMPv6
from scapy.utils import PcapReader
from collections import Counter, defaultdict
from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from xml.sax.saxutils import escape


# ---------------- PAGE SETTINGS ----------------
# ---------------- ERROR LOGGING ----------------

logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)
# ---------------- THREAT INTELLIGENCE FUNCTION ----------------

@st.cache_data(ttl=3600, show_spinner=False)
def check_otx_reputation(indicator, indicator_type):

    api_key = st.secrets.get("OTX_API_KEY", "")

    if not api_key:
        return "API key missing", "Configure OTX API key"

    if indicator_type == "IPv4":

        try:
            ip_obj = ipaddress.ip_address(indicator)

            if not isinstance(ip_obj, ipaddress.IPv4Address):
                return "Skipped", "Not an IPv4 address"

            if not ip_obj.is_global:
                return "Skipped", "Private or non-public IP"

        except ValueError:
            return "Invalid", "Invalid IP address"

        endpoint = (
            "https://otx.alienvault.com/api/v1/indicators/IPv4/"
            + indicator + "/general"
        )

    elif indicator_type == "IPv6":

        try:
            ip_obj = ipaddress.ip_address(indicator)

            if not isinstance(ip_obj, ipaddress.IPv6Address):
                return "Skipped", "Not an IPv6 address"

            if not ip_obj.is_global:
                return "Skipped", "Private or non-public IP"

            indicator = str(ip_obj)

        except ValueError:
            return "Invalid", "Invalid IPv6 address"

        endpoint = (
            "https://otx.alienvault.com/api/v1/indicators/IPv6/"
            + indicator + "/general"
        )



    elif indicator_type == "Domain":

        domain = indicator.strip().rstrip(".").lower()

        try:
            domain = domain.encode("idna").decode("ascii")

            labels = domain.split(".")

            if (
                len(domain) > 253
                or len(labels) < 2
                or any(
                    not label
                    or len(label) > 63
                    or label.startswith("-")
                    or label.endswith("-")
                    or not all(
                        char.isalnum() or char == "-"
                        for char in label
                    )
                    for label in labels
                )
            ):
                return "Invalid", "Invalid domain name"

        except (UnicodeError, AttributeError):
            return "Invalid", "Invalid domain name"

        indicator = domain

        endpoint = (
            "https://otx.alienvault.com/api/v1/indicators/domain/"
            + indicator + "/general"
        )

    else:
        return "Unsupported", "Indicator type not supported"

    headers = {
        "X-OTX-API-KEY": api_key
    }

    try:

        last_request = st.session_state.get(
            "otx_last_request_time", 0
        )

        elapsed = time.monotonic() - last_request

        if elapsed < 1:
            time.sleep(1 - elapsed)

        st.session_state["otx_last_request_time"] = time.monotonic()

        response = requests.get(
            endpoint,
            headers=headers,
            timeout=(5, 10)
        )

        if response.status_code == 200:

            data = response.json()

            pulse_count = data.get("pulse_info", {}).get(
                "count", 0
            )

            if pulse_count > 0:
                return (
                    "Flagged in OTX pulses",
                    str(pulse_count) + " pulse(s)"
                )

            return (
                "No pulse matches",
                "No associated OTX pulses found"
            )

        elif response.status_code == 401:
            return "Authentication failed", "Check your OTX API key"

        elif response.status_code == 429:
            return "Rate limited", "OTX request limit reached; try again later"

        else:
            return "Lookup failed", "HTTP " + str(response.status_code)

    except requests.exceptions.RequestException:
        return "Lookup failed", "Network connection or timeout error"

    except ValueError:
        return "Lookup failed", "Invalid response received"
st.set_page_config(
    page_title="Mini SOC-to-DFIR",
    layout="wide"
)
# ---------------- GOOGLE AUTHENTICATION ----------------

try:
    auth_configured = "auth" in st.secrets and "google" in st.secrets["auth"]
except Exception:
    auth_configured = False

if not auth_configured:
    st.title("Mini SOC-to-DFIR")
    st.subheader("Authentication Not Configured")
    st.error(
        "Google authentication secrets are missing. Configure `[auth]` and "
        "`[auth.google]` in `.streamlit/secrets.toml` (or Streamlit Cloud Secrets)."
    )
    st.stop()

if not getattr(st.user, "is_logged_in", False):

    st.title("Mini SOC-to-DFIR")
    st.subheader("Secure Login")
    st.info("Please log in using your Google account.")

    st.button(
        "Log in with Google",
        on_click=st.login,
        args=("google",)
    )

    st.stop()


# Authenticated user details
authenticated_user_id = str(
    st.user.get("sub", "")
)

authenticated_user_email = str(
    st.user.get("email", "")
)

if not authenticated_user_id:
    st.error("Unable to identify the logged-in user.")
    st.stop()
st.sidebar.write(
    "Logged in as:",
    authenticated_user_email
)

st.sidebar.button(
    "Logout",
    on_click=st.logout
)
st.title("Mini SOC-to-DFIR")
st.caption("Network Security Monitoring | Investigation | Evidence Integrity")


# ---------------- SIDEBAR ----------------

st.sidebar.title("Investigation Panel")
st.sidebar.write("Upload a PCAP file to begin.")

uploaded_file = st.sidebar.file_uploader(
    "Upload Network Capture",
    type=["pcap", "pcapng"],
    
)
st.sidebar.info("Supported formats: PCAP and PCAPNG")
st.sidebar.markdown("---")
st.sidebar.caption("Mini SOC-to-DFIR | Version 2")


# ---------------- MAIN PAGE ----------------

if uploaded_file is None:

    st.info("Please upload a PCAP file using the sidebar.")

    st.subheader("Application Modules")

    col1, col2, col3 = st.columns(3)

    col1.markdown("### Network Analysis")
    col1.write("Analyse packets, IP addresses, protocols and ports.")

    col2.markdown("### Threat Detection")
    col2.write("Identify possible suspicious network activities.")

    col3.markdown("### Evidence Integrity")
    col3.write("Calculate SHA-256 hashes for evidence verification.")

else:
    MAX_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB

    if uploaded_file.size > MAX_UPLOAD_SIZE:
        st.error("File exceeds the maximum allowed size of 100 MB.")
        st.stop()
    file_data = uploaded_file.getvalue()

    st.success(f"Uploaded successfully: {uploaded_file.name}")

    # ---------------- FILE INFORMATION ----------------

    file_hash = hashlib.sha256(file_data).hexdigest()

    st.header("1. Evidence Information")

    col1, col2 = st.columns(2)

    col1.metric("File Size", f"{len(file_data):,} bytes")
    col2.metric("File Format", uploaded_file.name.split(".")[-1].upper())

    st.write("**SHA-256 Hash**")
    st.code(file_hash)

    st.download_button(
        "Download SHA-256 Record",
        data=f"File: {uploaded_file.name}\nSHA-256: {file_hash}\n",
        file_name="evidence_hash.txt",
        mime="text/plain"
    )

    # ---------------- PACKET ANALYSIS ----------------
    def iter_pcap_packets(data):

        with PcapReader(BytesIO(data)) as reader:

            yield from reader

    try:
        analysis_cache_key = 'v3:' + file_hash
        cached_analysis = st.session_state.get('pcap_analysis_cache')

        if (
            cached_analysis is not None
            and cached_analysis.get('cache_key') == analysis_cache_key
        ):
            globals().update(cached_analysis['results'])
        else:
            MAX_PACKET_COUNT = 500000

            MAX_PACKET_COUNT = 500000

            total_packets = 0
            capture_start_time = None
            capture_end_time = None

            with st.spinner("Checking network capture..."):

                with PcapReader(BytesIO(file_data)) as reader:

                    for packet in reader:

                        total_packets += 1

                        if total_packets > MAX_PACKET_COUNT:
                            st.error(
                                "The capture exceeds the maximum allowed "
                                "limit of 500,000 packets."
                            )
                            st.stop()

                        timestamp = float(packet.time)

                        if capture_start_time is None:
                            capture_start_time = timestamp

                        capture_start_time = min(
                            capture_start_time, timestamp
                        )

                        capture_end_time = (
                            timestamp
                            if capture_end_time is None
                            else max(capture_end_time, timestamp)
                        )

            if total_packets == 0:
                st.warning("The uploaded capture contains no packets.")
                st.stop()
            source_ips = Counter()
            destination_ips = Counter()
            destination_ports = Counter()

            network_protocols = Counter()
            transport_protocols = Counter()
            tcp_flags = Counter()

            # DNS counters and response tracking
            dns_queries = Counter()
            dns_responses = 0
            dns_response_codes = Counter()
            dns_matched_responses = 0
            dns_unmatched_responses = 0
            pending_dns_queries = set()
            syn_only = 0
            syn_without_ack = 0
            syn_ack = 0
            rst_count = 0
            fin_count = 0
            udp_count = 0
            icmp_count = 0
            tcp_count = 0
            arp_count = 0
            ip_count = 0
            ipv6_count = 0
            icmpv6_count = 0
            icmpv6_types = Counter()
        
      
   

            # Time-window-based scan detection (10-second windows)
            scan_ports_window = defaultdict(set)
            scan_syn_window = Counter()
            horizontal_hosts_window = defaultdict(set)
            horizontal_syn_window = Counter()

            SCAN_WINDOW_SECONDS = 10
            # FIN, NULL and Xmas scan detection
            flag_scan_ports = defaultdict(set)
            flag_scan_packet_count = Counter()

            source_unique_destinations = defaultdict(set)
            source_syn_count = Counter()
            syn_only = 0
            syn_without_ack = 0
            packets_per_second = Counter()


     
  

            # ---------------- PROCESS PACKETS ----------------

            for packet in iter_pcap_packets(file_data):
                timestamp = float(packet.time)
            


                # DNS query and response analysis

                if DNS in packet:

                    dns = packet[DNS]

                    if dns.qr == 0 and DNSQR in packet:

                        dns_question = packet[DNSQR]

                        while isinstance(dns_question, DNSQR):

                            raw_name = dns_question.qname.decode(
                                "utf-8", errors="replace"
                            ).rstrip(".")

                            try:
                                query_name = raw_name.encode(
                                    "idna"
                                ).decode("ascii").lower()
                            except UnicodeError:
                                query_name = ""

                            if query_name:

                                dns_queries[query_name] += 1

                                pending_dns_queries.add((
                                    packet[IP].src if IP in packet else
                                    packet[IPv6].src if IPv6 in packet else "",
                                    packet[IP].dst if IP in packet else
                                    packet[IPv6].dst if IPv6 in packet else "",
                                    dns.id,
                                    query_name
                                ))

                            dns_question = dns_question.payload

                    elif dns.qr == 1:

                        dns_responses += 1
                        dns_response_codes[int(dns.rcode)] += 1

                        response_source = (
                            packet[IP].src if IP in packet else
                            packet[IPv6].src if IPv6 in packet else ""
                        )

                        response_destination = (
                            packet[IP].dst if IP in packet else
                            packet[IPv6].dst if IPv6 in packet else ""
                        )

                        response_key = (
                            response_destination,
                            response_source,
                            dns.id
                        )

                        matched_keys = [
                            item for item in pending_dns_queries
                            if item[:3] == response_key
                        ]

                        if matched_keys:
                            dns_matched_responses += 1
                            for item in matched_keys:
                                pending_dns_queries.discard(item)
                        else:
                            dns_unmatched_responses += 1

                # ARP analysis

                if ARP in packet:

                    arp_count += 1
                    network_protocols["ARP"] += 1

                # IPv4 and IPv6 analysis

                if IPv6 in packet:

                    ipv6_count += 1
                    src = packet[IPv6].src
                    dst = packet[IPv6].dst
                    network_protocols["IPv6"] += 1

                elif IP in packet:

                    ip_count += 1
                    src = packet[IP].src
                    dst = packet[IP].dst
                    network_protocols["IPv4"] += 1

                else:
                    src = ""
                    dst = ""

                if src and dst:

                    source_ips[src] += 1
                    destination_ips[dst] += 1
                    source_unique_destinations[src].add(dst)

                    # TCP analysis

                    if TCP in packet:

                        tcp_count += 1
                        transport_protocols["TCP"] += 1

                        tcp = packet[TCP]
                        port = int(tcp.dport)
                        flags = int(tcp.flags)

                        destination_ports[port] += 1

                        for bit, name in [
                            (0x01, "FIN"),
                            (0x02, "SYN"),
                            (0x04, "RST"),
                            (0x08, "PSH"),
                            (0x10, "ACK"),
                            (0x20, "URG"),
                            (0x40, "ECE"),
                            (0x80, "CWR")
                        ]:

                            if flags & bit:
                                tcp_flags[name] += 1

                        # SYN-without-ACK detection

                        if flags & 0x12 == 0x02:

                            syn_without_ack += 1
                            source_syn_count[src] += 1

                            time_window = int(
                                (timestamp - capture_start_time)
                                / SCAN_WINDOW_SECONDS
                            )

                            scan_ports_window[
                                (src, dst, time_window)
                            ].add(port)

                            scan_syn_window[
                                (src, dst, time_window)
                            ] += 1

                            horizontal_hosts_window[
                                (src, port, time_window)
                            ].add(dst)

                            horizontal_syn_window[
                                (src, port, time_window)
                            ] += 1

                        # FIN scan detection

                        if flags == 0x01:

                            flag_scan_ports[
                                (src, "FIN", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ].add(port)

                            flag_scan_packet_count[
                                (src, "FIN", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ] += 1

                        # NULL scan detection

                        elif flags == 0x00:

                            flag_scan_ports[
                                (src, "NULL", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ].add(port)

                            flag_scan_packet_count[
                                (src, "NULL", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ] += 1

                        # Xmas scan detection

                        elif flags == 0x29:

                            flag_scan_ports[
                                (src, "Xmas", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ].add(port)

                            flag_scan_packet_count[
                                (src, "Xmas", int(
                                    (timestamp - capture_start_time)
                                    / SCAN_WINDOW_SECONDS
                                ))
                            ] += 1

                        if flags == 0x02:
                            syn_only += 1

                        if flags & 0x12 == 0x12:
                            syn_ack += 1

                        if flags & 0x04:
                            rst_count += 1

                        if flags & 0x01:
                            fin_count += 1

                    # UDP analysis

                    elif UDP in packet:

                        udp_count += 1
                        transport_protocols["UDP"] += 1

                    # IPv4 ICMP analysis

                    elif ICMP in packet:

                        icmp_count += 1
                        transport_protocols["ICMP"] += 1

                    # IPv6 ICMP analysis

                    elif any(
                        issubclass(layer, _ICMPv6)
                        for layer in packet.layers()
                    ):

                        icmpv6_count += 1
                        transport_protocols["ICMPv6"] += 1

                        for layer in packet.layers():
                            if issubclass(layer, _ICMPv6):
                                icmpv6_type = getattr(
                                    packet[layer], "type", None
                                )

                                if icmpv6_type is not None:
                                    icmpv6_types[int(icmpv6_type)] += 1
                                break

                second = max(                    0,
                    int(timestamp - capture_start_time)
                )
                packets_per_second[second] += 1
            st.session_state['pcap_analysis_cache'] = {
                'cache_key': analysis_cache_key,
                'results': {
                    'total_packets': total_packets,
                    'source_ips': source_ips,
                    'destination_ips': destination_ips,
                    'destination_ports': destination_ports,
                    'network_protocols': network_protocols,
                    'transport_protocols': transport_protocols,
                    'tcp_flags': tcp_flags,
                    'dns_queries': dns_queries,
                    'dns_responses': dns_responses,
                    'dns_response_codes': dns_response_codes,
                    'dns_matched_responses': dns_matched_responses,
                    'dns_unmatched_responses': dns_unmatched_responses,
                    'syn_only': syn_only,
                    'syn_without_ack': syn_without_ack,
                    'syn_ack': syn_ack,
                    'rst_count': rst_count,
                    'fin_count': fin_count,
                    'udp_count': udp_count,
                    'icmp_count': icmp_count,
                    'tcp_count': tcp_count,
                    'arp_count': arp_count,
                    'ip_count': ip_count,
                    'ipv6_count': ipv6_count,
                    'icmpv6_count': icmpv6_count,
                    'icmpv6_types': dict(icmpv6_types),
                    'scan_ports_window': scan_ports_window,
                    'scan_syn_window': scan_syn_window,
                    'horizontal_hosts_window': horizontal_hosts_window,
                    'horizontal_syn_window': horizontal_syn_window,
                    'SCAN_WINDOW_SECONDS': SCAN_WINDOW_SECONDS,
                    'flag_scan_ports': flag_scan_ports,
                    'flag_scan_packet_count': flag_scan_packet_count,
                    'source_unique_destinations': source_unique_destinations,
                    'source_syn_count': source_syn_count,
                    'packets_per_second': packets_per_second,
                    'capture_start_time': capture_start_time,
                    'capture_end_time': capture_end_time,
                }
            }

        # ---------------- SUMMARY ----------------

        capture_duration = capture_end_time - capture_start_time

        unique_ports = len(destination_ports)

        st.header("2. Network Overview")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Total Packets", f"{total_packets:,}")
        c2.metric("TCP Packets", f"{tcp_count:,}")
        c3.metric("UDP Packets", f"{udp_count:,}")
        c4.metric("Unique Destination Ports", f"{unique_ports:,}")

        
        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Strict SYN-only Packets", f"{syn_only:,}")
        c2.metric("SYN-without-ACK Packets", f"{syn_without_ack:,}")
        c3.metric("SYN-ACK Packets", f"{syn_ack:,}")
        c4.metric("RST Packets", f"{rst_count:,}")

        st.metric("Capture Duration", f"{capture_duration:.2f} sec")


        # ---------------- TABS ----------------

        tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
            "Traffic Dashboard",
            "Network Investigation",
            "Security Alerts",
            "Evidence Integrity",
            "DNS Analysis",
            "Incident Response"
        ])

        # ---------------- TAB 1 ----------------

        with tab1:

            st.subheader("Protocol Distribution")

            protocol_df = pd.DataFrame([
                {"Protocol": "ARP", "Packets": arp_count},
                {"Protocol": "IPv4", "Packets": ip_count},
                {"Protocol": "IPv6", "Packets": ipv6_count},
                {"Protocol": "TCP", "Packets": tcp_count},
                {"Protocol": "UDP", "Packets": udp_count},
                {"Protocol": "ICMP", "Packets": icmp_count},
                {"Protocol": "ICMPv6", "Packets": icmpv6_count}
            ])
            protocol_df = protocol_df[
                protocol_df["Packets"] > 0
            ]

            fig = px.bar(
                protocol_df,
                x="Protocol",
                y="Packets",
                color="Protocol",
                title="Packet Counts by Protocol Layer"
            )

            st.plotly_chart(fig, use_container_width=True)
            if icmpv6_types:
                st.subheader("IPv6 ICMP Message Types")

                icmpv6_df = pd.DataFrame(
                    [
                        {
                            "ICMPv6 Type": str(message_type),
                            "Packets": count
                        }
                        for message_type, count in icmpv6_types.items()
                    ]
                ).sort_values("Packets", ascending=False)

                st.dataframe(
                    icmpv6_df,
                    use_container_width=True,
                    hide_index=True
                )
            else:
                st.caption("No ICMPv6 messages found in this capture.")

            st.caption(
                "IPv4 is a network-layer count. TCP, UDP and ICMP are "
                "transport/network-layer protocol counts, so these "
                "categories are not mutually exclusive."
            )

            st.subheader("Network Traffic Over Time")

            timing_df = pd.DataFrame(
                list(packets_per_second.items()),
                columns=["Second", "Packets"]
            ).sort_values("Second")

            fig = px.line(
                timing_df,
                x="Second",
                y="Packets",
                markers=True,
                title="Packets per Second"
            )

            st.plotly_chart(fig, use_container_width=True)

        # ---------------- TAB 2 ----------------

        with tab2:

            st.subheader("Source IP Addresses")

            source_df = pd.DataFrame(
                source_ips.most_common(20),
                columns=["Source IP", "Packet Count"]
            )

            st.dataframe(source_df, use_container_width=True)
            st.subheader("Potentially Suspicious Source IPs")

            unique_destination_threshold = st.number_input(
                "Flag source IPs contacting at least this many unique destinations",
                min_value=1,
                max_value=10000,
                value=20,
                step=1
            )

            syn_threshold = st.number_input(
                "Flag source IPs sending at least this many SYN-without-ACK packets",
                min_value=1,
                max_value=10000,
                value=50,
                step=1
            )

            suspicious_ip_rows = []

            for source_ip, packet_count in source_ips.items():
                unique_destinations = len(
                    source_unique_destinations[source_ip]
                )
                syn_count = source_syn_count[source_ip]
                reasons = []

                if unique_destinations >= unique_destination_threshold:
                    reasons.append(
                        f"{unique_destinations} unique destination IPs"
                    )

                if syn_count >= syn_threshold:
                    reasons.append(
                       f"{syn_count} SYN-without-ACK packets"
                    )

                if reasons:
                    suspicious_ip_rows.append({
                        "Source IP": source_ip,
                        "Packet Count": packet_count,
                        "Unique Destination IPs": unique_destinations,
                        "SYN-without-ACK Packets": syn_count,
                        "Reason for Flag": "; ".join(reasons)
                    })

            if suspicious_ip_rows:
                suspicious_ip_df = pd.DataFrame(suspicious_ip_rows)

                st.dataframe(
                    suspicious_ip_df.sort_values(
                        "Packet Count",
                        ascending=False
                    ),
                    use_container_width=True
                )

                st.warning(
                    "These IPs are flagged by configurable traffic thresholds. "
                    "This is an investigation lead, not proof of malicious activity."
                )
            else:
                st.info(
                    "No source IPs matched the selected traffic thresholds."
                )

            st.subheader("Destination IP Addresses")

            destination_df = pd.DataFrame(
                destination_ips.most_common(20),
                columns=["Destination IP", "Packet Count"]
            )

            st.dataframe(destination_df, use_container_width=True)

            st.subheader("Destination Port Analysis")

            port_df = pd.DataFrame(
                destination_ports.most_common(),
                columns=["Destination Port", "Packet Count"]
            )

            st.dataframe(
                port_df.head(30),
                use_container_width=True
            )

            st.download_button(
                "Download Destination Ports CSV",
                data=port_df.to_csv(index=False),
                file_name="destination_ports.csv",
                mime="text/csv"
            )

            st.subheader("TCP Flag Analysis")

            flag_df = pd.DataFrame(
                tcp_flags.items(),
                columns=["TCP Flag", "Count"]
            )

            st.dataframe(flag_df, use_container_width=True)

            st.write("SYN-only packets:", syn_only)
            st.write("SYN-ACK packets:", syn_ack)
            st.write("RST packets:", rst_count)
            st.write("FIN packets:", fin_count)

        # ---------------- TAB 3 ----------------

        with tab3:

            st.subheader("Suspicious Activity Detection")

            threshold = st.slider(
                "Minimum unique destination ports for a possible scan alert",
                min_value=10,
                max_value=1000,
                value=100,
                step=10
            )

            st.info(
                "Detection Methodology: The application identifies TCP "
                "packets with SYN set and ACK unset. It detects two "
                "possible scanning patterns. Vertical scanning is "
                "identified when one source IP contacts multiple "
                "destination ports on the same destination IP. "
                "Horizontal scanning is identified when one source IP "
                "contacts multiple destination IPs on the same "
                "destination port. An alert is generated when the "
                "number of unique ports or destination hosts reaches "
                "the selected threshold."
            )
            st.caption(
                "Severity thresholds: 100-199 = Medium, "
                "200-499 = High, 500 or more = Critical. "
                "Below 100 = Low when the selected alert threshold "
                "allows it. These are configurable heuristic thresholds, "
                "not universal security standards."
            )

            st.warning(
                "False positives may occur due to authorized Nmap scans, "
                "vulnerability assessments or legitimate network activity. "
                "The detector identifies SYN-based vertical and horizontal "
                "scanning, along with FIN, NULL and Xmas TCP flag patterns. "
                "These patterns are indicators for further investigation "
                "and do not independently confirm malicious activity."
            )

           

            alerts = []

            # Vertical TCP scan detection within 10-second windows

            for (src, dst, time_window), ports in scan_ports_window.items():

                unique_port_count = len(ports)

                if unique_port_count >= threshold:

                    if unique_port_count >= 500:
                        severity = "Critical"
                    elif unique_port_count >= 200:
                        severity = "High"
                    elif unique_port_count >= 100:
                        severity = "Medium"
                    else:
                        severity = "Low"

                    alerts.append({
                        "Source IP": src,
                        "Destination IP": dst,
                        "Unique Ports": unique_port_count,
                        "SYN-without-ACK Packets": scan_syn_window[
                            (src, dst, time_window)
                        ],
                        "Time Window (seconds)": (
                            f"{time_window * SCAN_WINDOW_SECONDS}-"
                            f"{(time_window + 1) * SCAN_WINDOW_SECONDS}"
                        ),
                        "Severity": severity,
                        "Detection": "Possible TCP SYN port scan",
                        "MITRE Technique ID": "T1046",
                        "MITRE Technique": "Network Service Discovery"
                    })

            # Horizontal TCP scan detection within 10-second windows

            for (src, port, time_window), hosts in horizontal_hosts_window.items():

                unique_host_count = len(hosts)

                if unique_host_count >= threshold:

                    if unique_host_count >= 500:
                        severity = "Critical"
                    elif unique_host_count >= 200:
                        severity = "High"
                    elif unique_host_count >= 100:
                        severity = "Medium"
                    else:
                        severity = "Low"

                    alerts.append({
                        "Source IP": src,
                        "Destination IP": "Multiple hosts",
                        "Unique Ports": 1,
                        "Unique Destination Hosts": unique_host_count,
                        "SYN-without-ACK Packets": horizontal_syn_window[
                            (src, port, time_window)
                        ],
                        "Time Window (seconds)": (
                            f"{time_window * SCAN_WINDOW_SECONDS}-"
                            f"{(time_window + 1) * SCAN_WINDOW_SECONDS}"
                        ),
                        "Severity": severity,
                        "Detection": f"Possible horizontal TCP scan on port {port}",
                        "MITRE Technique ID": "T1046",
                        "MITRE Technique": "Network Service Discovery"
                    })
            
            # FIN, NULL and Xmas scan alert generation

            for (src, scan_type, time_window), ports in flag_scan_ports.items():

                unique_port_count = len(ports)

                if unique_port_count >= threshold:

                    if unique_port_count >= 500:
                        severity = "Critical"
                    elif unique_port_count >= 200:
                        severity = "High"
                    elif unique_port_count >= 100:
                        severity = "Medium"
                    else:
                        severity = "Low"

                    alerts.append({
                        "Source IP": src,
                        "Destination IP": "Multiple destinations",
                        "Unique Ports": unique_port_count,
                        "Flag-pattern Packets": flag_scan_packet_count[
                            (src, scan_type, time_window)
                        ],
                        "Time Window (seconds)": (
                            f"{time_window * SCAN_WINDOW_SECONDS}-"
                            f"{(time_window + 1) * SCAN_WINDOW_SECONDS}"
                        ),
                        "Severity": severity,
                        "Detection": f"Possible TCP {scan_type} scan",
                        "MITRE Technique ID": "T1046",
                        "MITRE Technique": "Network Service Discovery"
                    })             

            if alerts:

                st.error(
                    f"{len(alerts)} possible scanning alert(s) detected."
                )

                alert_df = pd.DataFrame(alerts)

                st.dataframe(alert_df, use_container_width=True)

                st.warning(
                    "This is a traffic-pattern alert, not proof of malicious intent."
                )

                st.write("**Supporting evidence:**")

                for alert in alerts:

                    if alert["Detection"].startswith("Possible horizontal"):

                        st.write(
                            f"- {alert['Source IP']} sent "
                            f"{alert['SYN-without-ACK Packets']} SYN-without-ACK packets "
                            f"to {alert['Unique Destination Hosts']} different destination hosts "
                            f"on the same destination port."
                        )

                    elif alert["Detection"].startswith("Possible TCP SYN"):

                        st.write(
                            f"- {alert['Source IP']} sent "
                            f"{alert['SYN-without-ACK Packets']} SYN-without-ACK packets to "
                            f"{alert['Destination IP']} across "
                            f"{alert['Unique Ports']} unique destination ports."
                        )

                    else:

                        st.write(
                            f"- {alert['Source IP']} generated "
                            f"{alert['Flag-pattern Packets']} "
                            f"{alert['Detection']} across "
                            f"{alert['Unique Ports']} unique destination ports."
                        )

                    
                st.download_button(
                    "Download Security Alerts CSV",
                    data=alert_df.to_csv(index=False),
                    file_name="security_alerts.csv",
                    mime="text/csv"
                )

            else:

                st.success(
                    "No possible port-scanning pattern matched the selected threshold."
                )

            st.subheader("Detection Method")

            st.write(
                "The application detects possible TCP scanning using "
                "vertical, horizontal and TCP flag-pattern analysis. "
                "Vertical scanning is identified when one source IP "
                "contacts multiple destination ports on the same destination IP. "
                "Horizontal scanning is identified when one source IP contacts "
                "multiple destination IPs on the same destination port. "
                "Both SYN-based patterns are grouped into 10-second time windows. "
                "The application also checks for FIN scans (FIN flag only), "
                "NULL scans (no TCP flags set) and Xmas scans "
                "(FIN, PSH and URG flags set). These flag-pattern detections "
                "are also grouped into 10-second windows. "
                "Alerts are generated when the number of unique ports or hosts "
                "reaches the selected threshold. Severity is assigned according "
                "to the configured alert thresholds. These detections are "
                "investigation indicators and do not independently prove "
                "malicious activity."
            )
        # ---------------- TAB 4 ----------------

        
        with tab4:

            st.subheader("Evidence Integrity Verification")

            # Generate evidence hashes
            md5_hash = hashlib.md5(file_data).hexdigest()
            sha1_hash = hashlib.sha1(file_data).hexdigest()

            # Store the first acquisition time for this evidence file
            evidence_key = "evidence_acquisition_" + file_hash

            if evidence_key not in st.session_state:
                st.session_state[evidence_key] = (
                   datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                )

            acquisition_time = st.session_state[evidence_key]

            evidence_id = "EVD-" + file_hash[:12].upper()

            # Evidence chain of custody history

            evidence_conn = sqlite3.connect(
                "incidents.db",
                timeout=30
            )
            evidence_conn.execute("PRAGMA busy_timeout = 30000")
            evidence_conn.execute("""
                CREATE TABLE IF NOT EXISTS evidence_custody_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL,
                    action TEXT NOT NULL,
                    recorded_by TEXT,
                    notes TEXT,
                    recorded_at_utc TEXT NOT NULL,
                    owner_id TEXT
                )
            """)
            evidence_columns = [
                row[1]
                for row in evidence_conn.execute(
                    "PRAGMA table_info(evidence_custody_history)"
                ).fetchall()
            ]

            if "owner_id" not in evidence_columns:
                evidence_conn.execute(
                    "ALTER TABLE evidence_custody_history ADD COLUMN owner_id TEXT"
                )

            evidence_conn.commit()
            evidence_conn.close()

            st.subheader("Evidence Acquisition Details")

            examiner_name = st.text_input(
                "Examiner / Collector Name",
                key="examiner_" + file_hash
            )

            custody_notes = st.text_area(
                "Chain of Custody / Evidence Handling Notes",
                placeholder="Example: Evidence file uploaded for network investigation. Original file was retained without modification.",
                key="custody_" + file_hash
            )

            st.write("**Evidence ID:**", evidence_id)
            st.write("**Evidence File:**", uploaded_file.name)
            st.write("**File Size:**", f"{len(file_data):,} bytes")
            st.write("**File Type:**", uploaded_file.type or "Unknown")
            st.write("**Acquisition Date and Time:**", acquisition_time)

            st.subheader("Cryptographic Hash Values")

            st.caption(
                "SHA-256 is the primary cryptographic hash used for evidence "
                "integrity verification. MD5 and SHA-1 are provided only for "
                "legacy compatibility and reference purposes."
            )

            st.write("**MD5 Hash:**")
            st.code(md5_hash)

            st.write("**SHA-1 Hash:**")
            st.code(sha1_hash)

            st.write("**SHA-256 Hash:**")
            st.code(file_hash)
            
            st.success(
                "Evidence hashes calculated successfully. "
                "SHA-256 is the primary integrity verification reference."
            )

            st.info(
                "SHA-256 is used as the primary evidence integrity "
                "reference. A matching hash indicates that the file "
                "contents match the supplied reference."
            )

            # Record evidence acquisition event

            if st.button(
                "Record Evidence Acquisition",
                key="record_evidence_" + file_hash
            ):

                evidence_conn = sqlite3.connect(
                    "incidents.db",
                    timeout=30
                )
                evidence_conn.execute("PRAGMA busy_timeout = 30000")

                evidence_conn.execute("""
                    INSERT INTO evidence_custody_history (
                        evidence_id,
                        evidence_sha256,
                        action,
                        recorded_by,
                        notes,
                        recorded_at_utc,
                        owner_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    evidence_id,
                    file_hash,
                    "Evidence Acquired",
                    authenticated_user_email or authenticated_user_id,
                    (
                        "Examiner: " + (examiner_name or "Not provided")
                        + " | " + (custody_notes or "No handling notes provided")
                    ),
                    datetime.now(timezone.utc).strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    ),
                    authenticated_user_id
                ))
                evidence_conn.commit()
                evidence_conn.close()

                st.success(
                    "Evidence acquisition event recorded successfully."
                )

            # Record subsequent evidence handling activities

            st.subheader("Record Evidence Handling Activity")

            with st.form("custody_event_form_" + file_hash):

                custody_action = st.selectbox(
                    "Evidence Handling Activity",
                    [
                        "Evidence Reviewed",
                        "Evidence Transferred",
                        "Evidence Stored",
                        "Evidence Exported",
                        "Other Handling Activity"
                    ]
                )

                handling_notes = st.text_area(
                    "Handling Details",
                    placeholder=(
                        "Describe what was done, why it was done, "
                        "and any transfer details if applicable."
                    )
                )

                record_handling = st.form_submit_button(
                    "Record Handling Activity"
                )

                if record_handling:

                    if not handling_notes.strip():

                        st.warning(
                            "Please enter the evidence handling details."
                        )

                    else:

                        handling_conn = sqlite3.connect(
                            "incidents.db",
                            timeout=30
                        )
                        handling_conn.execute(
                            "PRAGMA busy_timeout = 30000"
                        )

                        handling_conn.execute("""
                            INSERT INTO evidence_custody_history (
                                evidence_id,
                                evidence_sha256,
                                action,
                                recorded_by,
                                notes,
                                recorded_at_utc,
                                owner_id
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                        """, (
                            evidence_id,
                            file_hash,
                            custody_action,
                            authenticated_user_email or authenticated_user_id,
                            handling_notes.strip(),
                            datetime.now(timezone.utc).strftime(
                                "%Y-%m-%d %H:%M:%S UTC"
                            ),
                            authenticated_user_id
                        ))

                        handling_conn.commit()
                        handling_conn.close()

                        st.success(
                            "Evidence handling activity recorded successfully."
                        )


            # Display latest custody history records

            st.subheader("Evidence Custody History")

            evidence_conn = sqlite3.connect(
                "incidents.db",
                timeout=30
            )
            evidence_conn.execute("PRAGMA busy_timeout = 30000")

            history_df = pd.read_sql_query(
                """
                SELECT
                    evidence_id,
                    action,
                    recorded_by,
                    notes,
                    recorded_at_utc
                FROM evidence_custody_history
                WHERE owner_id = ?
                ORDER BY history_id DESC
                LIMIT 10
                """,
                evidence_conn,
                params=(authenticated_user_id,)
            )
            evidence_conn.close()

            st.write("Current Evidence ID:", evidence_id)

            if not history_df.empty:
                st.dataframe(history_df, width="stretch")
            else:
                st.warning(
                    "The database contains no custody history records."
                )

            # Generate downloadable evidence acquisition record

            st.subheader("Evidence Acquisition Record")

            evidence_record = (
                "DIGITAL FORENSIC EVIDENCE RECORD\n"
                "================================\n\n"
                f"Evidence ID: {evidence_id}\n"
                f"Evidence File: {uploaded_file.name}\n"
                f"File Size: {len(file_data)} bytes\n"
                f"File Type: {uploaded_file.type or 'Unknown'}\n"
                f"Acquisition Date and Time: {acquisition_time}\n"
                f"Examiner / Collector: {examiner_name or 'Not provided'}\n\n"
                "CRYPTOGRAPHIC HASHES\n"
                "--------------------\n"
                "MD5 (Legacy Compatibility):\n"
                f"{md5_hash}\n"
                "SHA-1 (Legacy Compatibility):\n"
                f"{sha1_hash}\n"
                "SHA-256 (Primary Integrity Reference):\n"
                f"{file_hash}\n\n"
                "CHAIN OF CUSTODY / HANDLING NOTES\n"
                "---------------------------------\n"
                f"{custody_notes or 'No handling notes provided'}\n\n"
                "NOTE: This is an application-generated evidence record. "
                "Authenticated user identity is recorded for custody events. "
                "However, this is not a tamper-proof or immutable chain-of-custody system.\n"
            )

            st.download_button(
                "Download Evidence Acquisition Record",
                data=evidence_record,
                file_name="evidence_acquisition_record.txt",
                mime="text/plain"
            )

            st.subheader("Verify Evidence Integrity")

            original_hash = st.text_input(
                "Enter the original SHA-256 hash"
            )

            if st.button("Verify Evidence Integrity"):

                if original_hash.strip():

                    if original_hash.strip().lower() == file_hash.lower():

                        st.success(
                            "Integrity Verified: The uploaded file "
                            "matches the original SHA-256 hash."
                        )

                    else:

                        st.error(
                            "Integrity Warning: The uploaded file "
                            "does not match the original SHA-256 hash."
                        )

                else:

                    st.warning(
                        "Please enter the original SHA-256 hash."
                    )


        # ---------------- TAB 5: DNS ANALYSIS ----------------

        with tab5:

            st.subheader("DNS Query Analysis")

            col1, col2 = st.columns(2)

            col1.metric(
                "Unique DNS Names Queried",
                len(dns_queries)
            )

            col2.metric(
                "DNS Response Packets",
                dns_responses
            )
            dns_col3, dns_col4 = st.columns(2)

            dns_col3.metric(
                "Matched DNS Responses",
                dns_matched_responses
            )

            dns_col4.metric(
                "Unmatched DNS Responses",
                dns_unmatched_responses
            )

            if dns_response_codes:

                dns_rcode_names = {
                    0: "NOERROR",
                    1: "FORMERR",
                    2: "SERVFAIL",
                    3: "NXDOMAIN",
                    4: "NOTIMP",
                    5: "REFUSED"
                }

                dns_rcode_df = pd.DataFrame(
                    [
                        {
                            "Response Code": rcode,
                            "Code Name": dns_rcode_names.get(
                                rcode, f"RCODE {rcode}"
                            ),
                            "Response Count": count
                        }
                        for rcode, count in sorted(
                            dns_response_codes.items()
                        )
                    ]
                )

                st.markdown("**DNS Response Codes**")

                st.dataframe(
                    dns_rcode_df,
                    use_container_width=True,
                    hide_index=True
                )


            if dns_queries:

                dns_df = pd.DataFrame(
                    dns_queries.most_common(),
                    columns=["DNS Query Name", "Query Count"]
                )

                st.dataframe(
                    dns_df,
                    use_container_width=True
                )

                st.download_button(
                    "Download DNS Queries CSV",
                    data=dns_df.to_csv(index=False),
                    file_name="dns_queries.csv",
                    mime="text/csv"
                )

            else:

                st.info(
                    "No DNS queries were found in this capture."
                )

        # ---------------- INCIDENT RESPONSE ----------------

        
        with tab6:

            conn = sqlite3.connect(
                "incidents.db",
                timeout=30
            )
            conn.execute("PRAGMA busy_timeout = 30000")
            conn.row_factory = sqlite3.Row

            conn.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    source_ip TEXT,
                    destination_ip TEXT,
                    severity TEXT,
                    detection TEXT,
                    mitre_id TEXT,
                    status TEXT,
                    investigation_notes TEXT,
                    created_at TEXT,
                    evidence_id TEXT,
                    evidence_sha256 TEXT,
                    evidence_file TEXT
                )
            """)
            conn.commit()
            columns = [
                row["name"]
                for row in conn.execute(
                    "PRAGMA table_info(incidents)"
                ).fetchall()
            ]

            if "owner_id" not in columns:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN owner_id TEXT"
                )
                conn.commit()
            if "updated_at" not in columns:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN updated_at TEXT"
                )
                conn.commit()
            conn.execute("""
                CREATE TABLE IF NOT EXISTS incident_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    old_status TEXT,
                    new_status TEXT,
                    old_notes TEXT,
                    new_notes TEXT,
                    changed_at_utc TEXT NOT NULL,
                    recorded_by TEXT
                )
            """)
            conn.commit()

            st.subheader("Incident Management")

            st.write(
                "Create and manage security incidents. "
                "Incident records are stored in an SQLite database."
            )

            if alerts:

                alert_options = list(range(len(alerts)))

                with st.form("incident_creation_form"):

                    selected_alert = st.selectbox(
                        "Select detected security alert",
                        options=alert_options,
                        format_func=lambda i: (
                            alerts[i]["Source IP"]
                            + " -> "
                            + alerts[i]["Destination IP"]
                            + " | "
                            + alerts[i]["Severity"]
                        )
                    )

                    investigation_notes = st.text_area(
                        "Investigation Notes",
                        placeholder="Enter your investigation observations..."
                    )

                    create_incident = st.form_submit_button(
                        "Create Incident"
                    )

                    if create_incident:

                        selected = alerts[selected_alert]

                        incident_id = (
                            "INC-" + uuid.uuid4().hex[:8].upper()
                        )

                        linked_evidence_id = globals().get(
                            "evidence_id", "Not available"
                        )

                        linked_sha256 = globals().get(
                            "file_hash", "Not available"
                        )

                        linked_file = (
                            uploaded_file.name
                            if "uploaded_file" in globals()
                            and uploaded_file is not None
                            else "Not available"
                        )

  
                        conn.execute("""
                            INSERT INTO incidents (
                                incident_id,
                                source_ip,
                                destination_ip,
                                severity,
                                detection,
                                mitre_id,
                                status,
                                investigation_notes,
                                created_at,
                                evidence_id,
                                evidence_sha256,
                                evidence_file,
                                owner_id
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            incident_id,
                            selected["Source IP"],
                            selected["Destination IP"],
                            selected["Severity"],
                            selected["Detection"],
                            selected["MITRE Technique ID"],
                            "Open",
                            investigation_notes,
                            datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            linked_evidence_id,
                            linked_sha256,
                            linked_file,
                            authenticated_user_id
                        ))
                        conn.execute("""
                            INSERT INTO incident_history (
                                incident_id,
                                action,
                                old_status,
                                new_status,
                                old_notes,
                                new_notes,
                                changed_at_utc,
                                recorded_by
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            incident_id,
                            "Incident Created",
                            None,
                            "Open",
                            None,
                            investigation_notes,
                            datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            authenticated_user_email or authenticated_user_id
                        ))

                        conn.commit()

                        st.success(
                            "Incident saved successfully in the SQLite database."
                        )
            else:

                st.info(
                    "No security alerts are available to create an incident. "
                    "Upload a capture containing a detected alert first."
                )

            st.markdown("---")
            st.subheader("Incident Records")

            incident_rows = conn.execute(
                """
                SELECT *
                FROM incidents
                WHERE owner_id = ?
                ORDER BY created_at DESC
                """,
                (authenticated_user_id,)
            ).fetchall()
            if incident_rows:

                for incident in incident_rows:

                    with st.expander(
                        incident["incident_id"]
                        + " - "
                        + incident["severity"]
                    ):

                        st.write("**Source IP:**", incident["source_ip"])
                        st.write("**Destination IP:**", incident["destination_ip"])
                        st.write("**Detection:**", incident["detection"])
                        st.write("**MITRE Technique:**", incident["mitre_id"])
                        st.write("**Created At:**", incident["created_at"])
                        history_rows = conn.execute("""
                            SELECT *
                            FROM incident_history
                            WHERE incident_id = ?
                            ORDER BY changed_at_utc DESC
                        """, (incident["incident_id"],)).fetchall()

                        st.write("**Incident Change History:**")

                        if history_rows:
                            for history in history_rows:
                                st.write(
                                    history["action"],
                                    "|",
                                    history["changed_at_utc"],
                                    "|",
                                    history["recorded_by"]
                                )

                                st.write(
                                    "Status:",
                                    history["old_status"],
                                    "→",
                                    history["new_status"]
                                )

                                st.write(
                                    "Notes:",
                                    history["old_notes"],
                                    "→",
                                    history["new_notes"]
                                )
                                st.markdown("---")
                        else:
                            st.info("No incident history available.")

                        st.write("**Evidence ID:**", incident["evidence_id"])
                        st.write("**Evidence File:**", incident["evidence_file"])
                        st.write("**Evidence SHA-256:**")
                        st.code(incident["evidence_sha256"])

                        with st.form(
                            "update_" + incident["incident_id"]
                        ):

                            status_options = [
                                "Open",
                                "Investigating",
                                "Contained",
                                "Closed"
                            ]

                            current_status = incident["status"]

                            status = st.selectbox(
                                "Incident Status",
                                status_options,
                                index=status_options.index(current_status),
                                key="status_" + incident["incident_id"]
                            )

                            notes = st.text_area(
                                "Investigation Notes",
                                value=incident["investigation_notes"] or "",
                                key="notes_" + incident["incident_id"]
                            )

                            update_incident = st.form_submit_button(
                                "Save Incident Updates"
                            )

                            if update_incident:

                                old_status = incident["status"]
                                old_notes = incident["investigation_notes"] or ""

                                if status != old_status or notes != old_notes:

                                    changed_at = datetime.now(timezone.utc).isoformat(
                                        timespec="seconds"
                                    )

                                    conn.execute("""
                                        UPDATE incidents
                                        SET status = ?,
                                            investigation_notes = ?,
                                            updated_at = ?
                                        WHERE incident_id = ?
                                    """, (
                                        status,
                                        notes,
                                        changed_at,
                                        incident["incident_id"]
                                    ))

                                    conn.execute("""
                                        INSERT INTO incident_history (
                                            incident_id,
                                            action,
                                            old_status,
                                            new_status,
                                            old_notes,
                                            new_notes,
                                            changed_at_utc,
                                            recorded_by
                                        )
                                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                    """, (
                                        incident["incident_id"],
                                        "Incident Updated",
                                        old_status,
                                        status,
                                        old_notes,
                                        notes,
                                        changed_at,
                                        authenticated_user_email or authenticated_user_id
                                    ))
                                    conn.commit()

                                    st.success("Incident updated and history recorded.")

                                else:
                                    st.info("No changes detected.")
                                st.success("Incident updated successfully.")
                                st.rerun()

                incident_df = pd.read_sql_query(
                    """
                    SELECT *
                    FROM incidents
                    WHERE owner_id = ?
                    ORDER BY created_at DESC
                    """,
                    conn,
                    params=(authenticated_user_id,)
                )
                st.download_button(
                    "Download Incident Records CSV",
                    data=incident_df.to_csv(index=False),
                    file_name="incident_records.csv",
                    mime="text/csv"
                )

            else:

                st.info("No incidents have been created yet.")

            conn.close()

        # ---------------- IOC EXTRACTION ----------------

        st.markdown("---")
        st.header("6. IOC Extraction")

        st.write(
            "The following network indicators were extracted "
            "from the uploaded PCAP file. These are potential "
            "indicators for investigation, not confirmed threats."
        )

        ioc_records = []

        for ip, count in source_ips.items():
            ioc_records.append({
                "IOC Type": "Source IP",
                "Indicator": ip,
                "Occurrences": count
            })

        for ip, count in destination_ips.items():
            ioc_records.append({
                "IOC Type": "Destination IP",
                "Indicator": ip,
                "Occurrences": count
            })

        for domain, count in dns_queries.items():
            ioc_records.append({
                "IOC Type": "DNS Domain",
                "Indicator": domain,
                "Occurrences": count
            })
        st.session_state["ioc_records"] = ioc_records.copy()

        if ioc_records:

            ioc_df = pd.DataFrame(ioc_records)

            st.metric("Total Potential IOCs", len(ioc_df))

            st.dataframe(
                ioc_df,
                use_container_width=True
            )

            st.download_button(
                "Download IOC Report CSV",
                data=ioc_df.to_csv(index=False),
                file_name="ioc_report.csv",
                mime="text/csv"
            )

        else:

            st.info("No IP addresses or DNS indicators were found.")

        # ---------------- THREAT INTELLIGENCE ----------------

        st.markdown("---")
        st.header("7. Threat Intelligence - OTX")

        st.write(
            "Check extracted public IP addresses and DNS domains "
            "against AlienVault OTX threat-intelligence data."
        )

        if st.button("Run OTX Reputation Checks"):

            reputation_records = []

            checked_indicators = set()

            for ip in source_ips:

                if ip not in checked_indicators:

                    ip_type = (
                        "IPv6"
                        if ipaddress.ip_address(ip).version == 6
                        else "IPv4"
                    )

                    status, details = check_otx_reputation(
                        ip, ip_type
                    )
                    reputation_records.append({
                        "Type": "IP Address",
                        "Indicator": ip,
                        "OTX Status": status,
                        "Details": details
                    })

                    checked_indicators.add(ip)
            for ip in destination_ips:

                if ip not in checked_indicators:

                    ip_type = (
                        "IPv6"
                        if ipaddress.ip_address(ip).version == 6
                        else "IPv4"
                    )

                    status, details = check_otx_reputation(
                        ip, ip_type
                    )
                    status, details = check_otx_reputation(
                        ip, "IPv4"
                    )

                    reputation_records.append({
                        "Type": "Destination IP Address",
                        "Indicator": ip,
                        "OTX Status": status,
                        "Details": details
                    })

                    checked_indicators.add(ip)

            for domain in dns_queries:

                if domain not in checked_indicators:

                    status, details = check_otx_reputation(
                        domain, "Domain"
                    )

                    reputation_records.append({
                        "Type": "DNS Domain",
                        "Indicator": domain,
                        "OTX Status": status,
                        "Details": details
                    })

                    checked_indicators.add(domain)
            st.session_state["otx_reputation_records"] = (
                reputation_records.copy()
            )
            if reputation_records:

                reputation_df = pd.DataFrame(
                    reputation_records
                )

                st.dataframe(
                    reputation_df,
                    use_container_width=True
                )

                st.download_button(
                    "Download Threat Intelligence Report",
                    data=reputation_df.to_csv(index=False),
                    file_name="otx_reputation_report.csv",
                    mime="text/csv"
                )

            else:

                st.info(
                    "No IP addresses or DNS domains available for lookup."
                )


        # ---------------- PDF INVESTIGATION REPORT ----------------

        st.markdown("---")
        st.header("5. Automated Investigation Report")

        def create_pdf_report():

            pdf_buffer = BytesIO()

            document = SimpleDocTemplate(
                pdf_buffer,
                pagesize=A4,
                rightMargin=18 * mm,
                leftMargin=18 * mm,
                topMargin=18 * mm,
                bottomMargin=18 * mm
            )

            styles = getSampleStyleSheet()
            story = []

            story.append(Paragraph(
                "MINI SOC-to-DFIR INVESTIGATION REPORT",
                styles["Title"]
            ))

            story.append(Spacer(1, 8))

            story.append(Paragraph(
                "Network Traffic Analysis and Evidence Integrity",
                styles["Heading2"]
            ))

            story.append(Spacer(1, 12))

            # Evidence information

            story.append(Paragraph(
                "1. Evidence Information",
                styles["Heading2"]
            ))

            evidence_data = [
                ["Field", "Details"],
                ["PCAP File", escape(uploaded_file.name)],
                ["Evidence ID", evidence_id],
                ["Examiner / Collector", escape(examiner_name or "Not provided")],
                ["Custody Notes", escape(custody_notes or "Not provided")],  
                ["Report Generated (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")],
                ["File Size", f"{len(file_data):,} bytes"],
                ["Total Packets", str(total_packets)],
                ["IPv6 Packets", str(ipv6_count)],
                ["ICMPv6 Packets", str(icmpv6_count)],
                ["SHA-256", file_hash]
            ]

            evidence_table = Table(
                evidence_data,
                colWidths=[38 * mm, 125 * mm]
            )

            evidence_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 7)
            ]))

            story.append(evidence_table)
            story.append(Spacer(1, 15))

            # Network analysis

            story.append(Paragraph(
                "2. Network Analysis",
                styles["Heading2"]
            ))

            
            network_data = [
                ["Metric", "Observed Value"],
                ["IPv4 Packets", str(ip_count)],
                ["ARP Packets", str(arp_count)],
                ["TCP Packets", str(tcp_count)],
                ["UDP Packets", str(udp_count)],
                ["ICMP Packets", str(icmp_count)],
                ["Strict SYN-only Packets", str(syn_only)],
                ["SYN-without-ACK Packets", str(syn_without_ack)],
                ["SYN-ACK Packets", str(syn_ack)],
                ["RST Packets", str(rst_count)],
                ["Unique Destination Ports", str(unique_ports)],
                ["Capture Duration", f"{capture_duration:.2f} seconds"]
            ]


            network_table = Table(
                network_data,
                colWidths=[75 * mm, 88 * mm]
            )

            network_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6)
            ]))

            story.append(network_table)
            story.append(Spacer(1, 15))

            # Source IP addresses

            story.append(Paragraph(
                "3. Source IP Address Analysis",
                styles["Heading2"]
            ))

            source_data = [
                ["Source IP", "Packet Count"]
            ]

            for ip, count in source_ips.most_common(10):

                source_data.append([
                    ip,
                    str(count)
                ])

            source_table = Table(
                source_data,
                colWidths=[80 * mm, 83 * mm]
            )

            source_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9)
            ]))

            story.append(source_table)
            story.append(Spacer(1, 15))

            # Destination ports

            story.append(Paragraph(
                "4. Destination Port Analysis",
                styles["Heading2"]
            ))

            port_data = [
                ["Destination Port", "Packet Count"]
            ]

            for port, count in destination_ports.most_common(20):

                port_data.append([
                    str(port),
                    str(count)
                ])

            port_table = Table(
                port_data,
                colWidths=[80 * mm, 83 * mm]
            )

            port_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9)
            ]))

            story.append(port_table)
            story.append(Spacer(1, 15))

            # DNS analysis

            story.append(Paragraph(
                "5. DNS Query Analysis",
                styles["Heading2"]
            ))


            dns_data = [
                ["DNS Finding", "Observed Value"],
                ["Unique DNS Names Queried", str(len(dns_queries))],
                ["DNS Response Packets", str(dns_responses)],
                ["Matched DNS Responses", str(dns_matched_responses)],
                ["Unmatched DNS Responses", str(dns_unmatched_responses)]
            ]

            dns_rcode_names = {
                0: "NOERROR",
                1: "FORMERR",
                2: "SERVFAIL",
                3: "NXDOMAIN",
                4: "NOTIMP",
                5: "REFUSED"
            }

            for rcode, count in sorted(dns_response_codes.items()):

                code_name = dns_rcode_names.get(
                    rcode, f"RCODE {rcode}"
                )

                dns_data.append([
                    f"Response Code - {code_name}",
                    str(count)
                ])

            dns_table = Table(
                dns_data,
                colWidths=[80 * mm, 83 * mm]
            )

            dns_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6)
            ]))

            story.append(dns_table)
            story.append(Spacer(1, 10))

            # OTX Threat Intelligence Findings

            story.append(Paragraph(
                "6. OTX Threat Intelligence Findings",
                styles["Heading2"]
            ))

            otx_records = st.session_state.get(
                "otx_reputation_records", []
            )

            if otx_records:

                otx_data = [
                    ["Indicator Type", "Indicator", "OTX Status", "Details"]
                ]

                for item in otx_records:
                    otx_data.append([
                        escape(str(item["Type"])),
                        escape(str(item["Indicator"])),
                        escape(str(item["OTX Status"])),
                        escape(str(item["Details"]))
                    ])

                otx_table = Table(
                    otx_data,
                    colWidths=[35 * mm, 55 * mm, 38 * mm, 35 * mm],
                    repeatRows=1
                )

                otx_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))

                story.append(otx_table)

            else:

                story.append(Paragraph(
                    "No OTX reputation results were available "
                    "when this report was generated.",
                    styles["BodyText"]
                ))

            story.append(Spacer(1, 12))


            if dns_queries:

                story.append(Paragraph(
                    "Frequently Queried DNS Names:",
                    styles["Heading3"]
                ))

                for name, count in dns_queries.most_common(15):

                    story.append(Paragraph(
                        f"{escape(name)}: {count} querie(s)",
                        styles["BodyText"]
                    ))

            else:

                story.append(Paragraph(
                    "No DNS queries were found in this capture.",
                    styles["BodyText"]
                ))

            story.append(Spacer(1, 15))
            # IOC Extraction Findings

            story.append(Paragraph(
                "7. IOC Extraction Findings",
                styles["Heading2"]
            ))

            saved_iocs = st.session_state.get(
                "ioc_records", []
            )

            if saved_iocs:

                ioc_data = [
                    ["IOC Type", "Indicator", "Occurrences"]
                ]

                for item in saved_iocs:
                    ioc_data.append([
                        escape(str(item["IOC Type"])),
                        escape(str(item["Indicator"])),
                        str(item["Occurrences"])
                    ])

                ioc_table = Table(
                    ioc_data,
                    colWidths=[40 * mm, 85 * mm, 38 * mm],
                    repeatRows=1
                )

                ioc_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))

                story.append(ioc_table)

            else:

                story.append(Paragraph(
                    "No IOC records were available.",
                    styles["BodyText"]
                ))

            story.append(Spacer(1, 12))

            # Incident Management Records

            story.append(Paragraph(
                "8. Incident Management Records",
                styles["Heading2"]
            ))

            incident_pdf_conn = sqlite3.connect(
                "incidents.db",
                timeout=30
            )
            incident_pdf_conn.execute("PRAGMA busy_timeout = 30000")
            incident_pdf_conn.row_factory = sqlite3.Row
            try:
                pdf_incidents = incident_pdf_conn.execute("""
                    SELECT *
                    FROM incidents
                    WHERE owner_id = ?
                    ORDER BY created_at DESC
                """, (authenticated_user_id,)).fetchall()
                if pdf_incidents:

                    for incident in pdf_incidents:

                        story.append(Paragraph(
                            "Incident ID: " + escape(str(incident["incident_id"])),
                            styles["Heading3"]
                        ))

                        incident_data = [
                            ["Field", "Recorded Information"],
                            ["Source IP", str(incident["source_ip"] or "Not available")],
                            ["Destination IP", str(incident["destination_ip"] or "Not available")],
                            ["Severity", str(incident["severity"] or "Not available")],
                            ["Detection", str(incident["detection"] or "Not available")],
                            ["MITRE Technique ID", str(incident["mitre_id"] or "Not available")],
                            ["Current Status", str(incident["status"] or "Not available")],
                            ["Investigation Notes", str(incident["investigation_notes"] or "Not provided")],
                            ["Created At", str(incident["created_at"] or "Not available")],
                            ["Updated At", str(incident["updated_at"] or "Not available")],
                            ["Evidence ID", str(incident["evidence_id"] or "Not available")],
                            ["Evidence File", str(incident["evidence_file"] or "Not available")],
                            ["Evidence SHA-256", str(incident["evidence_sha256"] or "Not available")]
                        ]

                        incident_table_data = [
                            [
                                Paragraph(escape(str(row[0])), styles["BodyText"]),
                                Paragraph(escape(str(row[1])), styles["BodyText"])
                            ]
                            for row in incident_data
                        ]

                        incident_table = Table(
                            incident_table_data,
                            colWidths=[45 * mm, 125 * mm],
                            repeatRows=1
                        )

                        incident_table.setStyle(TableStyle([
                            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                            ("FONTSIZE", (0, 0), (-1, -1), 8),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 5),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 5)
                        ]))

                        story.append(incident_table)
                        story.append(Spacer(1, 8))

                        history_records = incident_pdf_conn.execute("""
                            SELECT *
                            FROM incident_history
                            WHERE incident_id = ?
                            ORDER BY changed_at_utc ASC
                        """, (incident["incident_id"],)).fetchall()

                        story.append(Paragraph(
                            "Incident Change History",
                            styles["Heading3"]
                        ))

                        if history_records:

                            history_data = [[
                                "Action",
                                "Old Status",
                                "New Status",
                                "Changed At (UTC)",
                                "Recorded By"
                            ]]

                            for history in history_records:
                                history_data.append([
                                    escape(str(history["action"] or "")),
                                    escape(str(history["old_status"] or "N/A")),
                                    escape(str(history["new_status"] or "N/A")),
                                    escape(str(history["changed_at_utc"] or "")),
                                    escape(str(history["recorded_by"] or "Unknown"))
                                ])

                            history_table = Table(
                                history_data,
                                colWidths=[32 * mm, 25 * mm, 25 * mm, 50 * mm, 38 * mm],
                                repeatRows=1
                            )

                            history_table.setStyle(TableStyle([
                                ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                                ("FONTSIZE", (0, 0), (-1, -1), 7),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")
                            ]))

                            story.append(history_table)

                        else:
                            story.append(Paragraph(
                                "No incident change history was recorded.",
                                styles["BodyText"]
                            ))

                        story.append(Spacer(1, 15))

                else:
                    story.append(Paragraph(
                        "No incident records were available when this report was generated.",
                        styles["BodyText"]
                    ))

            finally:
                incident_pdf_conn.close()

            story.append(Spacer(1, 12))

            # Security alerts

            story.append(Paragraph(
                "9. Security Findings",
                styles["Heading2"]
            ))
            # Potentially suspicious source IP findings

            story.append(Paragraph(
                "Potentially Suspicious Source IP Analysis",
                styles["Heading3"]
            ))

            if suspicious_ip_rows:

                suspicious_data = [
                    [
                        "Source IP",
                        "Packet Count",
                        "Unique Destinations",
                        "SYN-without-ACK Packets",
                        "Reason"
                    ]
                ]

                for item in suspicious_ip_rows:

                    suspicious_data.append([
                        escape(str(item["Source IP"])),
                        str(item["Packet Count"]),
                        str(item["Unique Destination IPs"]),
                        str(item["SYN-without-ACK Packets"]),
                        escape(str(item["Reason for Flag"]))
                    ])

                suspicious_table = Table(
                    suspicious_data,
                    colWidths=[
                        32 * mm,
                        25 * mm,
                        30 * mm,
                        27 * mm,
                        49 * mm
                    ],
                    repeatRows=1
                )

                suspicious_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 6)
                ]))

                story.append(suspicious_table)

                story.append(Paragraph(
                    "These IP addresses matched the configured traffic "
                    "thresholds. This indicates potentially unusual activity "
                    "and requires further investigation; it does not prove "
                    "malicious behaviour.",
                    styles["BodyText"]
                ))

            else:

                story.append(Paragraph(
                    "No source IPs matched the configured suspicious-traffic "
                    "thresholds.",
                    styles["BodyText"]
                ))


            story.append(Spacer(1, 12))

            story.append(Paragraph(
                "Scan Detection Configuration",
                styles["Heading3"]
            ))

            threshold_text = (
                "Detection window: 10 seconds.<br/>"
                "Medium severity: 100 or more unique destination ports.<br/>"
                "High severity: 200 or more unique destination ports.<br/>"
                "Critical severity: 500 or more unique destination ports.<br/>"
                "Detection logic: TCP SYN packets without ACK, "
                "grouped by source and destination within the detection window."
            )

            story.append(Paragraph(
                threshold_text,
                styles["BodyText"]
            ))

            story.append(Spacer(1, 12))


            # SYN Port Scan Severity Analysis

            story.append(Paragraph(
                "SYN Port Scan Severity Analysis",
                styles["Heading3"]
            ))

            if alerts:

                severity_data = [
                    [
                        "Source IP",
                        "Destination IP",
                        "Unique Ports",
                        "SYN-without-ACK",
                        "Severity",
                        "MITRE ID",
                        "MITRE Technique",
                        "MITRE Tactic"
                    ]
                ]

                for item in alerts:

                    severity_data.append([
                        escape(str(item["Source IP"])),
                        escape(str(item["Destination IP"])),
                        str(item["Unique Ports"]),
                        str(item["SYN-without-ACK Packets"]),
                        escape(str(item["Severity"])),
                        escape(str(item["MITRE Technique ID"])),
                        escape(str(item["MITRE Technique"])),
                        "Discovery"
                    ])

                severity_table = Table(
                    severity_data,
                    colWidths=[
                        22 * mm,
                        22 * mm,
                        17 * mm,
                        17 * mm,
                        17 * mm,
                        16 * mm,
                        29 * mm,
                        18 * mm
                    ],
                    repeatRows=1
                )

                severity_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 6),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 6)
                ]))

                story.append(severity_table)

                story.append(Paragraph(
                    "MITRE ATT&CK mapping: T1046 - Network Service Discovery "
                    "(Discovery tactic). This is a potential technique mapping, "
                    "not confirmation of malicious activity.",
                    styles["BodyText"]
                ))

                story.append(Paragraph(
                    "Severity is assigned using configurable unique-port "
                    "thresholds. A possible port scan is an investigation "
                    "lead and does not independently confirm malicious activity.",
                    styles["BodyText"]
                ))

            else:

                story.append(Paragraph(
                    "No TCP SYN port scan alerts were detected using "
                    "the configured threshold.",
                    styles["BodyText"]
                ))

            story.append(Spacer(1, 12))


            if alerts:

                for alert in alerts:

                    finding = (
                        f"Detection: {alert['Detection']}<br/>"
                        f"Severity: {alert['Severity']}<br/>"
                        f"Source IP: {alert['Source IP']}<br/>"
                        f"Destination IP: {alert['Destination IP']}<br/>"
                        f"Unique Ports: {alert['Unique Ports']}<br/>"
                        f"SYN-without-ACK Packets: {alert['SYN-without-ACK Packets']}"
                    )

                    story.append(
                        Paragraph(finding, styles["BodyText"])
                    )

                    story.append(Spacer(1, 8))

            else:

                story.append(Paragraph(
                    "No possible port-scanning pattern matched the selected threshold.",
                    styles["BodyText"]
                ))

            story.append(Spacer(1, 12))

            story.append(Paragraph(
                "10. Investigation Conclusion and Recommendations",
                styles["Heading2"]
            ))

            conclusion = (
                f"The analysis processed {total_packets} packets. "
                f"It identified {unique_ports} unique TCP destination ports "
                f"and {syn_without_ack} SYN-without-ACK packets. "
            )

            if alerts:

                conclusion += (
                    "A possible TCP SYN port-scanning pattern was detected. "
                    "Further investigation and validation are recommended."
                )

            else:

                conclusion += (
                    "No port-scanning pattern matched the configured detection "
                    "threshold. This does not establish that the traffic was safe."
                )

            story.append(
                Paragraph(conclusion, styles["BodyText"])
            )

            story.append(Spacer(1, 8))

            story.append(Paragraph(
                "Recommendations: Review the source and destination systems, "
                "inspect relevant packet evidence in Wireshark, and compare "
                "the evidence hash with a separately preserved reference hash.",
                styles["BodyText"]
            ))

            story.append(Spacer(1, 15))

            story.append(Paragraph(
                "Report generated automatically by the Mini SOC-to-DFIR application.",
                styles["Italic"]
            ))

            document.build(story)

            pdf_buffer.seek(0)

            return pdf_buffer.getvalue()

        pdf_data = create_pdf_report()

        st.download_button(
            "Download Investigation Report (PDF)",
            data=pdf_data,
            file_name="Mini_SOC_DFIR_Investigation_Report.pdf",
            mime="application/pdf"
        )

        # ---------------- INVESTIGATION SUMMARY ----------------

        st.markdown("---")

        st.subheader("Investigation Summary")

        summary = f"""
MINI SOC-TO-DFIR INVESTIGATION SUMMARY

File: {uploaded_file.name}
Total Packets: {total_packets}
IPv4 Packets: {ip_count}
ARP Packets: {arp_count}
TCP Packets: {tcp_count}
UDP Packets: {udp_count}
ICMP Packets: {icmp_count}

SYN-without-ACK Packets: {syn_without_ack}
SYN-ACK Packets: {syn_ack}
RST Packets: {rst_count}

Unique Destination Ports: {unique_ports}
Capture Duration: {capture_duration:.2f} seconds

Unique DNS Names Queried: {len(dns_queries)}
Potentially Suspicious Source IPs:
{chr(10).join(
    f"{item['Source IP']} - {item['Reason for Flag']}"
    for item in suspicious_ip_rows
) if suspicious_ip_rows else "None matched the configured thresholds"}
DNS Response Packets: {dns_responses}
DNS Query Names: {", ".join(dns_queries.keys()) if dns_queries else "None"}

SHA-256: {file_hash}

This summary is generated automatically by the application.
"""

        st.download_button(
            "Download Investigation Summary",
            data=summary,
            file_name="investigation_summary.txt",
            mime="text/plain"
        )

        st.success("Network analysis completed successfully!")

    except Exception:

        error_id = str(uuid.uuid4())

        logger.exception(
            "Network analysis failed. Error ID: %s",
            error_id
        )

        st.error(
            "The uploaded file could not be analysed. "
            f"Reference ID: {error_id}"
        )

        st.info(
            "Please check whether the uploaded PCAP file is valid "
            "and supported. If the issue continues, contact the "
            "administrator and provide the reference ID."
        )
st.markdown("---")
st.caption("Mini SOC-to-DFIR | Network Investigation and Evidence Integrity")