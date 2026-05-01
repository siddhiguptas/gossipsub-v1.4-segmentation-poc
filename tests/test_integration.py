"""
End-to-end integration tests.

Simulates the full lifecycle: publish → segment → relay → reassemble → deliver.
Tests at realistic message sizes (1 MiB, 5 MiB, 10 MiB).
"""

import os

import pytest

from gossipsub_segmentation.buffer import ReassemblyManager, SegmentResult
from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import segment_message, should_segment


class TestEndToEnd:
    """Full segment → reassemble lifecycle tests."""

    @pytest.fixture
    def config(self) -> SegmentationConfig:
        return SegmentationConfig(
            segment_size=64 * 1024,      # 64 KiB
            segment_threshold=256 * 1024, # 256 KiB
            max_message_size=16 * 1024 * 1024,  # 16 MiB
        )

    def _run_roundtrip(
        self, data: bytes, topic: str, config: SegmentationConfig
    ) -> bytes:
        """Segment a message and reassemble it, returning the result."""
        assert should_segment(data, config)

        segments = segment_message(topic, data, config)
        mgr = ReassemblyManager(config)

        result_data = None
        for seg in segments:
            result, msg = mgr.handle_segment(seg)
            if result == SegmentResult.COMPLETED:
                result_data = msg

        assert result_data is not None, "Reassembly did not complete"
        return result_data

    def test_1mib_roundtrip(self, config: SegmentationConfig):
        """1 MiB message: segment → reassemble → verify."""
        data = os.urandom(1 * 1024 * 1024)
        result = self._run_roundtrip(data, "test/1mib", config)
        assert result == data

    def test_5mib_roundtrip(self, config: SegmentationConfig):
        """5 MiB message: segment → reassemble → verify."""
        data = os.urandom(5 * 1024 * 1024)
        result = self._run_roundtrip(data, "test/5mib", config)
        assert result == data

    def test_10mib_roundtrip(self, config: SegmentationConfig):
        """10 MiB message: segment → reassemble → verify."""
        data = os.urandom(10 * 1024 * 1024)
        result = self._run_roundtrip(data, "test/10mib", config)
        assert result == data

    def test_out_of_order_delivery(self, config: SegmentationConfig):
        """Segments arriving in reverse order still reassemble correctly."""
        import random

        data = os.urandom(1 * 1024 * 1024)
        segments = segment_message("test/shuffle", data, config)

        random.shuffle(segments)

        mgr = ReassemblyManager(config)
        result_data = None
        for seg in segments:
            result, msg = mgr.handle_segment(seg)
            if result == SegmentResult.COMPLETED:
                result_data = msg

        assert result_data == data

    def test_multiple_concurrent_groups(self, config: SegmentationConfig):
        """Multiple messages being reassembled simultaneously."""
        messages = [os.urandom(512 * 1024) for _ in range(5)]
        all_segments = [
            segment_message(f"test/group{i}", msg, config)
            for i, msg in enumerate(messages)
        ]

        mgr = ReassemblyManager(config)
        results: dict[str, bytes] = {}

        # Interleave segments from different groups.
        import random

        flat = [(seg, i) for i, segs in enumerate(all_segments) for seg in segs]
        random.shuffle(flat)

        for seg, group_idx in flat:
            result, msg = mgr.handle_segment(seg)
            if result == SegmentResult.COMPLETED:
                results[seg.topic_id] = msg

        assert len(results) == 5
        for i, msg in enumerate(messages):
            assert results[f"test/group{i}"] == msg

    def test_relay_simulation(self, config: SegmentationConfig):
        """
        Simulate a 2-hop relay:
            Publisher → Relay Node → Receiver

        The relay node receives segments and forwards them.
        The receiver reassembles.
        """
        data = os.urandom(512 * 1024)
        segments = segment_message("test/relay", data, config)

        # Relay node: receives segments, can verify per-segment checksums,
        # and forwards them. It does NOT need to reassemble.
        for seg in segments:
            assert seg.verify_checksum(), "Relay: per-segment checksum failed"

        # Receiver: reassembles.
        mgr = ReassemblyManager(config)
        result_data = None
        for seg in segments:
            result, msg = mgr.handle_segment(seg)
            if result == SegmentResult.COMPLETED:
                result_data = msg

        assert result_data == data

    def test_segment_count_for_known_sizes(self, config: SegmentationConfig):
        """Verify expected segment counts for common payload sizes."""
        seg_size = config.segment_size

        cases = [
            (1 * 1024 * 1024, 16),      # 1 MiB / 64 KiB = 16
            (5 * 1024 * 1024, 80),      # 5 MiB / 64 KiB = 80
            (10 * 1024 * 1024, 160),    # 10 MiB / 64 KiB = 160
        ]

        for size, expected_count in cases:
            data = os.urandom(size)
            segments = segment_message("t", data, config)
            assert len(segments) == expected_count, (
                f"Expected {expected_count} segments for {size} bytes, "
                f"got {len(segments)}"
            )
