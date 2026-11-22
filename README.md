# Network Security and Firewall Monitoring System

## Run the simulation

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Install the required packages:

   ```bash
   pip install -r requirements.txt
   ```

4. Start the dashboard:

   ```bash
   streamlit run app.py
   ```

5. A browser tab opens. Edit firewall rules, test an individual packet, then click **Simulate Network Traffic**.

## What it demonstrates

- Simulated incoming and outgoing packets
- Firewall rules based on source IP/network, port and TCP/UDP protocol
- ALLOW/BLOCK decisions using first-match rules
- Default-deny behavior when no rule matches
- Detection of repeated blocked attempts from the same source
- Security alerts, dashboard metrics, filters and CSV log export

## Important note

This is a safe educational simulation. It generates sample packet records and does not capture, inspect, or block traffic on a real network.
