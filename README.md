# Network Defense Lab

What happens when a programming mistake sends private insurance claims to the wrong server? This lab recreates that leak with real network traffic, catches it with Suricata, tunes out the false alarms, then fixes the cause.

[![Capture and verify network evidence](https://github.com/Nabeelfarooqi/network-defense/actions/workflows/verify.yml/badge.svg)](https://github.com/Nabeelfarooqi/network-defense/actions/workflows/verify.yml)

## Result

Both rules were run on the same packet capture. It holds one leaked claim and two harmless status messages sent to the outside service, plus claims sent to the approved service.

| Suricata rule | Leaks caught | False alarms | Leaks missed |
| --- | ---: | ---: | ---: |
| Baseline: any POST to the outside service | 1 of 1 | 2 | 0 |
| Tuned: only when the body has a claim ID | 1 of 1 | 0 | 0 |

After the fix, the sender refuses to open the connection, so the claim never leaves. Status messages still get through.

These numbers describe one small, labeled capture. They show the rule works on this traffic, not how it would do on a real network.

## How it works

```mermaid
flowchart LR
    sender[Claims service] -->|claims| ok[Approved service]
    sender -->|status messages| out[Outside service]
    sender -. "leaked claim (blocked after the fix)" .-> out
    sender --> pcap[tcpdump packet capture]
    pcap --> base[Suricata: baseline rule]
    pcap --> tuned[Suricata: tuned rule]
    base --> report[HTML evidence report]
    tuned --> report
```

Three Linux containers talk over an isolated Docker network. The sender captures its own packets with tcpdump. Suricata then replays that file against each rule, and a Python report matches every alert to the exact request and delivery receipt behind it. If an expected alert is missing, or an extra one appears, the run fails.

## The tuning problem

The second version of the rule looked for the text `DEMO-CLAIM-` anywhere in a message. That worked until a harmless status message mentioned the label in a note, and the false alarms came back. The third version matches the claim ID **field** instead:

```
http.request_body; content:"|22|claim_id|22 3A 22|DEMO-CLAIM-"
```

Its blind spots: it expects compact JSON, so extra spaces would get past it, and it can only read unencrypted traffic. On a real encrypted connection you would watch the sender's own logs instead. That is why the lab also fixes the sender rather than relying on detection.

## Run it

You need Docker with Compose, on macOS or Linux.

```bash
git clone https://github.com/Nabeelfarooqi/network-defense.git
cd network-defense
bash run-lab.sh
```

It takes a few minutes the first time. Each run gets its own folder in `evidence/` with the packet capture (which opens in Wireshark), Suricata's logs and `report.html`.

To test a rule change against the same traffic:

```bash
bash run-lab.sh replay evidence/run-FOLDER
```

## Code

| File | Job |
| --- | --- |
| [lab/sensor/](lab/sensor) | The two Suricata rules and the replay script |
| [lab/traffic/capture.py](lab/traffic/capture.py) | Sends the messages, captures packets and enforces the fix |
| [lab/report/build.py](lab/report/build.py) | Matches alerts to requests and writes the report |

GitHub runs the whole lab on every push, on both x86 and ARM. [The lab guide](docs/guide.md) explains the evidence files and exercises. All claims are made up.
