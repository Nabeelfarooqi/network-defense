"""Render a local evidence report and check the six labeled traffic controls."""

import argparse
import hashlib
import json
from collections import Counter
from html import escape
from pathlib import Path
from string import Template

RULE_SID = 1000101
SENDER = "10.77.0.10"
APPROVED = "10.77.0.20"
EXTERNAL = "10.77.0.30"
PHASES = {"observe": "Before the fix", "enforce": "After the fix"}
CASES = {
    "approved-claim": ("Claim to approved service", APPROVED),
    "external-status": ("Status message to unapproved service", EXTERNAL),
    "external-claim": ("Claim to unapproved service", EXTERNAL),
}


def read_json(path, issues, fallback):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        issues.append(f"Cannot read {path.name}: {error}")
        return fallback


def read_events(path, issues):
    events = []
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if not line.strip():
                    continue
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("expected a JSON object")
                events.append(event)
    except (OSError, ValueError) as error:
        issues.append(f"Cannot read {path.parent.name}/{path.name} near record {len(events) + 1}: {error}")
    return events


def matching_alert(http, alert):
    # Keep Suricata's 64-bit flow IDs as Python integers; browsers may round them.
    if http.get("flow_id") is None or http["flow_id"] != alert.get("flow_id"):
        return False
    if http.get("tx_id") is None or alert.get("tx_id") is None:
        # The generator opens a distinct connection for each request.
        return True
    return http["tx_id"] == alert["tx_id"]


def block_json(title, records):
    if not records:
        return ""
    body = escape("\n".join(json.dumps(record, indent=2, ensure_ascii=False) for record in records))
    return f"<h4>{escape(title)}</h4><pre tabindex=\"0\"><code>{body}</code></pre>"


def scenario(phase, kind, rows, replays, scores):
    case_id = f"{phase}-{kind}"
    label, destination = CASES[kind]
    blocked = phase == "enforce" and kind == "external-claim"
    expected_alerts = int(phase == "observe" and kind == "external-claim")
    expected_http = int(not blocked)
    failures = []
    if len(rows) != 1:
        failures.append(f"Expected one sender record for {case_id}. Found {len(rows)}.")
    row = rows[0] if rows else {}
    path = f"/events/{case_id}"
    if row and (row.get("phase"), row.get("kind"), row.get("path"), row.get("destination")) != (phase, kind, path, destination):
        failures.append("The sender record has an unexpected phase, request type, URL or destination.")
    expected_outcome = "blocked" if blocked else "delivered"
    if row.get("outcome") != expected_outcome:
        failures.append(f"Expected the sender to record {expected_outcome}.")
    if blocked:
        if any(row.get(key) is not None for key in ("http_status", "receipt", "src_port")):
            failures.append("The denied request unexpectedly has a connection, response, or receipt.")
    else:
        receipt = row.get("receipt") or {}
        role = "approved" if destination == APPROVED else "unapproved"
        if row.get("http_status") != 201 or not isinstance(receipt, dict) or receipt.get("receiver") != role:
            failures.append("Expected HTTP 201 and a receipt from the intended test service.")

    # Find every observation of the unique URI first. A mismatched port or duplicate
    # must make the check fail instead of being silently discarded during the join.
    matches = {}
    for variant, replay in replays.items():
        seen_http = [event for event in replay["http"] if event["http"].get("url") == path]
        if len(seen_http) != expected_http:
            failures.append(f"{variant} replay expected {expected_http} HTTP transaction(s) with this URL. Found {len(seen_http)}.")
        for event in seen_http:
            flow = (event.get("src_ip"), event.get("src_port"), event.get("dest_ip"), event.get("dest_port"))
            if flow != (SENDER, row.get("src_port"), destination, 8080) or event["http"].get("http_method") != "POST":
                failures.append(f"{variant} HTTP method or endpoints disagree with the recorded sender operation.")
            if event["http"].get("status") != 201:
                failures.append(f"{variant} capture lacks the HTTP 201 response confirming this delivery.")
        seen_alerts = [event for event in replay["alerts"] if any(matching_alert(http, event) for http in seen_http)]
        expected_matches = expected_alerts if variant == "Tuned" else int(not blocked and destination == EXTERNAL)
        if len(seen_alerts) != expected_matches:
            failures.append(f"{variant} rule expected {expected_matches} matching alert(s). Found {len(seen_alerts)}.")
        if blocked:
            control_paths = {f"/events/{phase}-approved-claim", f"/events/{phase}-external-status"}
            captured = {event["http"].get("url") for event in replay["http"]}
            if not control_paths.issubset(captured):
                failures.append(f"{variant} replay lacks the two delivered controls needed to interpret an absent transfer.")
        elif row.get("outcome") == "delivered" and row.get("http_status") == 201:
            # Count individual observed alerts. A blocked transfer never enters the labeled delivery set.
            scores[variant]["true" if expected_alerts else "false"] += len(seen_alerts)
            if not seen_alerts and expected_alerts:
                scores[variant]["misses"] += 1
        matches[variant] = (seen_http, seen_alerts)
    seen_http, seen_alerts = matches["Tuned"]
    baseline_alerts = matches["Baseline"][1]
    state = "failed" if failures else "passed"
    sender_result = row.get("outcome") or "missing"
    expected = {
        "approved-claim": "The approved service should receive the synthetic claim with no policy alert.",
        "external-status": "A routine status message is allowed. The broad rule flags it. The tuned rule should ignore it.",
        "external-claim": ("The sender should deny the transfer before a connection is opened."
                           if blocked else "The transfer should reach the unapproved service and trigger the claims rule."),
    }[kind]
    issues = "".join(f"<li>{escape(item)}</li>" for item in failures)
    review = f'<ul class="errors">{issues}</ul>' if issues else ""
    details = (
        block_json("Sender record", rows)
        + block_json("Captured HTTP transaction", seen_http)
        + block_json(f"Baseline rule alert · SID {RULE_SID}", baseline_alerts)
        + block_json(f"Tuned rule alert · SID {RULE_SID}", seen_alerts)
    )
    html = f"""<details class="case {state}">
<summary><span class="case-label">{escape(label)}</span>
<span data-name="Sender">{escape(str(sender_result).capitalize())}</span>
<span data-name="HTTP transactions">{len(seen_http)}</span><span data-name="Baseline alerts">{len(baseline_alerts)}</span>
<span data-name="Tuned alerts">{len(seen_alerts)}</span>
<strong class="result" data-name="Check">{state.capitalize()}</strong></summary>
<div class="detail"><p>{escape(expected)}</p><p class="url"><code>{escape(path)}</code></p>{review}{details}</div></details>"""
    return html, not failures


def build(run):
    issues = []
    manifest = read_json(run / "scenarios.json", issues, {})
    rows = manifest.get("scenarios", []) if isinstance(manifest, dict) else []
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or not isinstance(rows, list):
        issues.append("Expected scenario manifest version 1 with a scenarios list.")
        rows = []
    if any(not isinstance(row, dict) for row in rows):
        issues.append("A sender record is malformed.")
        rows = [row for row in rows if isinstance(row, dict)]
    if len(rows) != 6:
        issues.append(f"Expected exactly six sender records. Found {len(rows)}.")
    pcap = run / "traffic.pcap"
    capture_sha = None
    if pcap.is_file() and pcap.stat().st_size > 24:
        digest = hashlib.sha256()
        with pcap.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        capture_sha = digest.hexdigest()
    else:
        issues.append("The original packet capture is missing or empty.")
    replays = {}
    for variant, directory in [("Baseline", "baseline"), ("Tuned", "replay")]:
        summary = read_json(run / directory / "summary.json", issues, {})
        if not isinstance(summary, dict) or summary.get("rule_set") != variant.lower() or not capture_sha or summary.get("capture_sha256") != capture_sha:
            issues.append(f"{variant} summary does not identify this capture and rule set.")
        events = read_events(run / directory / "eve.json", issues)
        replays[variant] = {
            "http": [e for e in events if e.get("event_type") == "http" and isinstance(e.get("http"), dict)],
            "alerts": [e for e in events if e.get("event_type") == "alert" and isinstance(e.get("alert"), dict)
                       and e["alert"].get("signature_id") == RULE_SID],
        }
    for variant, expected in [("Baseline", 3), ("Tuned", 1)]:
        observed = len(replays[variant]["alerts"])
        if observed != expected:
            issues.append(f"Expected {expected} {variant.lower()} alert(s) for the full capture. Found {observed}.")
    scores = {variant: Counter() for variant in replays}
    results = Counter()
    sections = []
    for phase, heading in PHASES.items():
        entries = []
        for kind in CASES:
            matching = [row for row in rows if row.get("id") == f"{phase}-{kind}"]
            html, passed = scenario(phase, kind, matching, replays, scores)
            results[phase] += int(passed)
            entries.append(html)
        sections.append(f'<section><h2>{heading}</h2><div class="cases"><div class="headings" aria-hidden="true">'
                        f'<span>Transfer</span><span>Sender</span><span>HTTP records</span><span>Baseline alerts</span><span>Tuned alerts</span><span>Check</span>'
                        f'</div>{"".join(entries)}</div></section>')
    count = sum(results.values())
    clean = count == 6 and not issues
    headline = "All six controls passed" if clean else "Evidence checks need review"
    if clean:
        lead = ("Suricata flagged the synthetic claim sent to the unapproved service. "
                "With the sender policy enabled, that transfer was denied and the other two test requests were still delivered.")
    else:
        lead = f"{count} of 6 scenario checks passed. Open the records below to review the measurements."
    issues_html = "".join(f"<li>{escape(issue)}</li>" for issue in issues)
    links = {"traffic.pcap": "Packet capture", "baseline/eve.json": "Baseline events",
             "replay/eve.json": "Tuned events", "scenarios.json": "Sender records"}
    evidence = " · ".join(f'<a href="{path}">{name}</a>' for path, name in links.items() if (run / path).is_file())
    cards = []
    for variant, score in scores.items():
        fields = [("true", "true alert"), ("false", "false alert"), ("misses", "missed violation")]
        measured = " · ".join(f"{score[key]} {name}{'' if score[key] == 1 else 's'}" for key, name in fields)
        if not replays[variant]["http"] or not rows:
            measured = "Insufficient transaction evidence"
        cards.append(f"<p><strong>{variant} rule</strong><br>{measured}</p>")
    page = Template(Path(__file__).with_name("report.html").read_text(encoding="utf-8")).substitute(
        headline=headline, lead=lead, scores="".join(cards), issues=(f'<ul class="errors">{issues_html}</ul>' if issues_html else ""),
        sections="\n".join(sections), evidence=evidence or "No source files found.",
        capture_sha=capture_sha or "unavailable", sid=RULE_SID,
    )
    output = run / "report.html"
    output.write_text(page, encoding="utf-8")
    print(f"{headline}. Report: {output}")
    return clean


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="folder with scenarios.json, traffic.pcap, baseline/eve.json and replay/eve.json")
    args = parser.parse_args()
    if not args.run.is_dir():
        parser.error("The run directory must exist.")
    raise SystemExit(0 if build(args.run.resolve()) else 1)
