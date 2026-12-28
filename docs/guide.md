# Lab guide

## Run on your Mac

Start Docker Desktop, download and extract the repository ZIP into Downloads, then run this in Terminal:

```bash
bash "$HOME/Downloads/network-defense-lab-main/run-lab.sh"
```

The first run downloads the images. The launcher opens the evidence report in your browser when it finishes. Each run saves its own packet capture, sender records, Suricata logs and report in `evidence/run-…/`. It shuts down its temporary services after the run. If running from a Git checkout, use `bash run-lab.sh` from the repo root.

The sender finalizes its packet capture inside Linux before copying it into the evidence folder. A short UDP datagram at the end marks the capture boundary. The report verifies each delivered HTTP transaction and its 201 response against the sender's receipt. If capture fails, the run folder retains `tcpdump.log`, the available sender records and any partial capture for diagnosis.

## What to do with your first capture

1. Expand **Status message to unapproved service** under **Before the fix**. Compare the captured HTTP request and the two rules' alerts. Identify what made the first rule fire on permitted traffic.
2. Expand **Claim to unapproved service**. Match the sender's destination and response receipt to the HTTP transaction, then match the transaction to the alert by flow ID. Open the file **Packet capture** in Wireshark if installed. Filter on `http.request.method == "POST"` to see the requests. If port 8080 is displayed as TCP, choose **Analyze → Decode As** and select HTTP for that port.
3. Compare the same operations under **After the fix**. The sender allows health messages out but checks the destination of claim records before opening a socket. Inspect the denied operation and the two successful deliveries in the same phase. A quiet sensor alone cannot establish that a control worked.
4. Make a rule change yourself. In `lab/sensor/tuned.rules`, narrow the body match from `DEMO-CLAIM-` to `DEMO-CLAIM-NOMATCH`. Predict which test will fail, then replay the original capture. Use the folder path printed by your first run:

```bash
bash run-lab.sh replay "/path/to/your/evidence/run-folder"
```

The launcher writes a new report and returns a failing exit status when the detector misses a known transfer. Restore the original marker, replay the same capture and check your prediction.

### Rule tuning result

The heartbeat includes the harmless note `DEMO-CLAIM- is the training label`. Revision 2 matched this text anywhere in the HTTP request body. Revision 3 matches the prefix `"claim_id":"DEMO-CLAIM-` emitted by the sender. On the Mac capture with SHA-256 `590b6dd22d5440da66dfe698ed679400e09bff2e8cb4b3969b3cad8601354706`, revision 2 generated one true and two false alerts. Revision 3 retained the true alert, suppressed both heartbeat alerts, and passed all six checks. This byte pattern depends on the sender’s compact JSON formatting.

## Evidence and limits

| Evidence | What to verify |
| --- | --- |
| `traffic.pcap` | Actual packets between the lab services. Both rules analyze exactly this file. |
| `scenarios.json` | The sender's decision and a fresh receiver receipt for each delivered request. A blocked request has no receipt. |
| `baseline/eve.json` and `replay/eve.json` | HTTP records and rule alerts written by Suricata. Match actual requests to alerts. |
| `baseline/summary.json` and `replay/summary.json` | Rule and capture fingerprints for comparing runs. |
| `report.html` | Per-request checks, measured alerts and missed violations. Expand any operation to inspect the records. |

The fixture exercises three operations twice. There are five delivered requests and one application denial in a successful run. The baseline should find the one prohibited transfer and flag two permitted status messages. The tuned rule should still find the transfer and suppress both false alerts. These counts apply to this small labeled capture. The marker is deliberately observable in cleartext HTTP. An encrypted production connection would require a different observation point, such as the sender's structured audit log.

## Code map

| File | Responsibility |
| --- | --- |
| `lab/traffic/capture.py` | Python sender, fixed destinations, request generation, application egress policy and tcpdump capture. |
| `lab/traffic/receiver.py` | Python HTTP receiver that acknowledges actual deliveries. |
| `lab/sensor/baseline.rules`, `tuned.rules` | Suricata rule language. The first rule checks method and destination. The second adds a request-body condition. |
| `lab/sensor/replay.py` | Replays the packet capture and preserves original Suricata EVE records. |
| `lab/report/build.py` | Correlates sender and HTTP evidence, checks alerts and produces the local HTML report. |
| `compose.yaml`, `run-lab.sh` | Docker Compose topology and a Bash launcher for capture and replay. |

[Suricata packet replay](https://docs.suricata.io/en/latest/manpages/suricata.html) · [Suricata EVE records](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html) · [NIST CSF 2.0](https://www.nist.gov/cyberframework/faqs) · [CIS Control 13](https://www.cisecurity.org/controls/network-monitoring-and-defense)
