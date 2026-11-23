import json
import tempfile
import unittest
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from threading import Event
from unittest.mock import patch

from lab.traffic import capture


class CaptureFinalizationTests(unittest.TestCase):
    def test_final_marker_split_across_pipe_reads_is_seen_and_data_preserved(self):
        class ShortReads(BytesIO):
            def read1(self, size):
                return self.read(min(3, size))

        marker = b"end-of-capture-control"
        content = b"earlier packets" + marker + b"trailing packets"
        reached = Event()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "traffic.pcap"
            capture.save_stream(ShortReads(content), output, marker, reached)
            self.assertTrue(reached.is_set())
            self.assertEqual(output.read_bytes(), content)

    def test_capture_published_only_after_buffered_writer_closes(self):
        # The concrete packet format is verified by the real Suricata replay in CI.
        # Split bytes stand in for payload spread across different packet records.
        packet_bytes = b"packet-1:9e2c7" + b"|framing|" + b"packet-2:60dab4"
        token = "9e2c760dab4"

        @contextmanager
        def buffered_capture(output, log):
            log.write_text("listening on test interface\n")
            yield
            output.write_bytes(packet_bytes)

        def completed_operation(phase, kind, category, receiver):
            blocked = phase == "enforce" and kind == "external-claim"
            return {
                "id": f"{phase}-{kind}",
                "outcome": "blocked" if blocked else "delivered",
                "receipt": None if blocked else {"token": token, "receiver": receiver},
            }

        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)
            with patch.object(capture, "capture_packets", buffered_capture), \
                    patch.object(capture, "exercise", completed_operation):
                capture.main(evidence)
            self.assertEqual((evidence / "traffic.pcap").read_bytes(), packet_bytes)
            manifest = json.loads((evidence / "scenarios.json").read_text())
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual([row["outcome"] for row in manifest["scenarios"]],
                             ["delivered"] * 5 + ["blocked"])

    def test_failed_capture_keeps_diagnostics_without_publishing_success(self):
        @contextmanager
        def failed_capture(output, log):
            log.write_text("capture stopped before draining packets\n")
            output.write_bytes(b"incomplete capture")
            yield
            raise RuntimeError("failed to finalize capture")

        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp)
            with patch.object(capture, "capture_packets", failed_capture), \
                    patch.object(capture, "exercise", return_value={"id": "sample", "outcome": "delivered"}):
                with self.assertRaisesRegex(RuntimeError, "failed to finalize capture"):
                    capture.main(evidence)
            self.assertFalse((evidence / "traffic.pcap").exists())
            self.assertIn("draining packets", (evidence / "tcpdump.log").read_text())
            self.assertEqual((evidence / "traffic.partial.pcap").read_bytes(), b"incomplete capture")


if __name__ == "__main__":
    unittest.main()
