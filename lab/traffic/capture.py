"""Capture synthetic application traffic before and after enabling an egress policy."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from threading import Event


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
        record["note"] = "DEMO-CLAIM- is the training label"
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


def sender_interface():
    # Linux SIOCGIFADDR returns the IPv4 address assigned to this interface.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            try:
                address = fcntl.ioctl(sock, 0x8915, struct.pack("256s", name.encode()))
            except OSError:
                continue
            if socket.inet_ntoa(address[20:24]) == SENDER:
                return name
    raise RuntimeError(f"No lab network interface has sender address {SENDER}")


def save_stream(pipe, output, marker, reached):
    # Consume tcpdump continuously. The short UDP marker fits in one datagram,
    # but its bytes can span two reads of the operating system pipe.
    tail = b""
    with output.open("wb") as stream:
        while chunk := pipe.read1(65536):
            stream.write(chunk)
            if not reached.is_set():
                window = tail + chunk
                if marker in window:
                    reached.set()
                tail = window[-(len(marker) - 1):]


@contextmanager
def capture_packets(output, log_path):
    marker_port = 49081
    marker = b"capture-finished-" + secrets.token_bytes(24)
    reached = Event()
    # The extra lab-only UDP packet marks the end of the ordered capture.
    args = ["tcpdump", "-i", sender_interface(), "-p", "-nn", "--immediate-mode", "-U", "-s", "0",
            "-Z", "tcpdump", "-w", "-", f"host {SENDER} and (tcp port {PORT} or udp dst port {marker_port})"]
    capture_uid = pwd.getpwnam("tcpdump").pw_uid
    with ThreadPoolExecutor(max_workers=1) as pool, log_path.open("w") as log:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=log,
                                env={**os.environ, "LC_ALL": "C"})
        writer = pool.submit(save_stream, proc.stdout, output, marker, reached)
        try:
            deadline = time.monotonic() + 8
            while "listening on" not in log_path.read_text():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Packet capture did not start: " + log_path.read_text())
                time.sleep(0.05)
            yield
            # All HTTP operations have completed. Seeing our final datagram
            # on the capture pipe is independent of TCP segmentation and host file sharing.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                control.bind((SENDER, 0))
                deadline = time.monotonic() + 5
                while not reached.is_set() and proc.poll() is None and time.monotonic() < deadline:
                    control.sendto(marker, (APPROVED, marker_port))
                    reached.wait(0.25)
            if not reached.is_set():
                print("Capture marker not observed. Checking the finalized HTTP evidence.", flush=True)
        finally:
            if proc.poll() is None:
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
            try:
                writer.result()
            finally:
                proc.stdout.close()
    if proc.returncode or output.stat().st_size <= 24:
        raise RuntimeError("Packet capture did not finish successfully: " + log_path.read_text())


def main(evidence=Path("/evidence")):
    evidence.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="claims-capture-") as work_dir:
        work = Path(work_dir)
        pcap = work / "traffic.pcap"
        log = work / "tcpdump.log"
        rows = []
        try:
            with capture_packets(pcap, log):
                for phase in ("observe", "enforce"):
                    for kind, category, receiver in SCENARIOS:
                        row = exercise(phase, kind, category, receiver)
                        rows.append(row)
                        print(f"{row['id']}: {row['outcome']}", flush=True)
            # Publish closed files. Docker Desktop never has to read a live host-mounted PCAP.
            shutil.copyfile(pcap, evidence / "traffic.partial.pcap")
            (evidence / "traffic.partial.pcap").replace(evidence / "traffic.pcap")
        except Exception:
            if pcap.exists():
                shutil.copyfile(pcap, evidence / "traffic.partial.pcap")
            raise
        finally:
            if log.exists():
                shutil.copyfile(log, evidence / "tcpdump.log")
            (evidence / "scenarios.json").write_text(
                json.dumps({"schema_version": 1, "scenarios": rows}, indent=2) + "\n")


if __name__ == "__main__":
    main()
