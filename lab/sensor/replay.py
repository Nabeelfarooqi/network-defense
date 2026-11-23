"""Replay a capture with one Suricata rule set and preserve its original EVE records."""

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def analyze(capture, output, rule_set):
    rules = Path(__file__).with_name(rule_set + ".rules")
    summary = {
        "engine_version": subprocess.check_output(["suricata", "-V"], text=True).strip(),
        "rule_set": rule_set,
        "rule_sha256": digest(rules),
        "capture_sha256": digest(capture),
        "alerts": 0,
        "http_transactions": 0,
        "flows": 0,
    }
    # Leave completed runs intact. A failed replay can be retried using the
    # same output path because it has not published an incomplete evidence set.
    if output.exists():
        raise ValueError(f"Choose a new output directory; {output} already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".sensor-") as work:
        logs = Path(work) / "logs"
        logs.mkdir()
        # Docker endpoint captures may precede NIC checksum offload.
        subprocess.run(
            ["suricata", "--init-errors-fatal", "--runmode", "single", "-k", "none",
             "--set", "unix-command.enabled=no",
             "-c", "/etc/suricata/suricata.yaml", "-S", str(rules),
             "-l", str(logs), "-r", str(capture)],
            check=True,
        )
        with (logs / "eve.json").open() as records, (logs / "alerts.ndjson").open("w") as alerts:
            for line in records:
                record = json.loads(line)
                kind = record["event_type"]
                if kind == "alert":
                    alerts.write(line)
                    summary["alerts"] += 1
                elif kind == "http":
                    summary["http_transactions"] += 1
                elif kind == "flow":
                    summary["flows"] += 1
        if summary["http_transactions"] == 0:
            raise ValueError("No HTTP transactions decoded; check the capture and EVE HTTP logging")
        with (logs / "packets.txt").open("w") as packets:
            subprocess.run(["tcpdump", "-n", "-q", "-tttt", "-r", str(capture)], stdout=packets, check=True)
        (logs / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        logs.rename(output)
    print(f"{rule_set}: {summary['alerts']} alerts from {summary['http_transactions']} HTTP transactions in {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("output", type=Path, help="new directory for EVE, alerts, packet list and summary")
    parser.add_argument("rule_set", choices=["baseline", "tuned"], nargs="?", default="tuned")
    args = parser.parse_args()
    try:
        analyze(args.capture.resolve(), args.output.resolve(), args.rule_set)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Sensor replay failed: {error}\n")


if __name__ == "__main__":
    main()
