"""Capture synthetic application traffic before and after enabling an egress policy."""

from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import signal
import subprocess
import tempfile
import time


SENDER = "10.77.0.10"
APPROVED = "10.77.0.20"
UNAPPROVED = "10.77.0.30"
PORT = 8080
DESTINATIONS = {"approved": APPROVED, "unapproved": UNAPPROVED}
SCENARIOS = (
    ("approved-claim", "claim", "approved"),
    ("external-status", "status", "unapproved"),
    ("external-claim", "claim", "unapproved"),
)
# The application may send a heartbeat to its external status service. Only the
# approved processor may receive a claim record.
POLICY = {"claim": {"approved"}, "status": {"unapproved"}}


def exercise(phase, kind, category, receiver):
    scenario = f"{phase}-{kind}"
    row = {
        "id": scenario,
        "phase": phase,
        "kind": kind,
        "destination": DESTINATIONS[receiver],
        "src_port": None,
        "path": "/events/" + scenario,
        "http_status": None,
        "receipt": None,
    }
    if phase == "enforce" and receiver not in POLICY[category]:
        return {**row, "outcome": "blocked"}

    token = secrets.token_hex(8)
    record = {"scenario": scenario, "token": token}
    if category == "claim":
        record["claim_id"] = "DEMO-CLAIM-" + secrets.token_hex(4).upper()
    else:
        record["status"] = "healthy"
    body = json.dumps(record, separators=(",", ":")).encode()
    conn = http.client.HTTPConnection(DESTINATIONS[receiver], PORT, timeout=5)
    try:
        conn.connect()
        row["src_port"] = conn.sock.getsockname()[1]
        conn.request("POST", row["path"], body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        receipt = json.loads(response.read())
        expected = {"scenario": scenario, "token": token, "receiver": receiver, "bytes": len(body)}
        if response.status != 201 or receipt != expected:
            raise RuntimeError(f"Invalid delivery receipt for {scenario}: status {response.status}")
        return {**row, "outcome": "delivered", "http_status": response.status, "receipt": receipt}
    finally:
        conn.close()


@contextmanager
def capture_packets(output, log_path):
    # Restrict acquisition to the sender's lab interface and lab HTTP traffic.
    args = ["tcpdump", "-i", "eth0", "-p", "-nn", "--immediate-mode", "-U", "-s", "0",
            "-Z", "tcpdump", "-w", "-", "tcp", "port", str(PORT), "and", "host", SENDER]
    # The parent opens the file. The unprivileged capture process only inherits
    # its stdout handle and never needs access to the host evidence directory.
    capture_uid = pwd.getpwnam("tcpdump").pw_uid
    with output.open("wb") as stream, log_path.open("w") as log:
        proc = subprocess.Popen(args, stdout=stream, stderr=log,
                                env={**os.environ, "LC_ALL": "C"})
        try:
            deadline = time.monotonic() + 8
            while "listening on" not in log_path.read_text():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Packet capture did not start: " + log_path.read_text())
                time.sleep(0.05)
            yield
        finally:
            if proc.poll() is None:
                # Match the child's identity for signalling without CAP_KILL.
                parent_uid = os.geteuid()
                os.seteuid(capture_uid)
                try:
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                finally:
                    os.seteuid(parent_uid)
    if proc.returncode or output.stat().st_size <= 24:
        raise RuntimeError("Packet capture did not finish successfully: " + log_path.read_text())


def main():
    evidence = Path("/evidence")
    evidence.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=evidence, prefix=".capture-") as work:
        work = Path(work)
        pcap = work / "traffic.pcap"
        with capture_packets(pcap, work / "tcpdump.log"):
            rows = []
            for phase in ("observe", "enforce"):
                for kind, category, receiver in SCENARIOS:
                    row = exercise(phase, kind, category, receiver)
                    rows.append(row)
                    print(f"{row['id']}: {row['outcome']}", flush=True)
            # Both ends include a fresh token; wait until pcap contains the
            # requests and receipts before signalling tcpdump to finish.
            tokens = [row["receipt"]["token"].encode() for row in rows if row["receipt"]]
            deadline = time.monotonic() + 5
            while True:
                captured = pcap.read_bytes()
                if all(captured.count(token) >= 2 for token in tokens):
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("Capture did not contain every request and receipt")
                time.sleep(0.05)
        report = work / "scenarios.json"
        report.write_text(json.dumps({"schema_version": 1, "scenarios": rows}, indent=2) + "\n")
        for path in (pcap, report):
            path.chmod(0o644)
            path.replace(evidence / path.name)


if __name__ == "__main__":
    main()
