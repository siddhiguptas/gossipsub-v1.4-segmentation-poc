"""
Performance benchmarks comparing segmented vs. full-message propagation.

This isn't a unit test — it measures and reports metrics that demonstrate
the value proposition of segmentation:
    - Segmentation throughput (bytes/sec)
    - Reassembly throughput (bytes/sec)
    - Memory overhead per segment
    - Time-to-first-relay (how quickly a relay node can start forwarding)
"""

import os
import sys
import time

import pytest

from gossipsub_segmentation.buffer import ReassemblyManager, SegmentResult
from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import segment_message


class TestBenchmark:
    """Performance benchmarks."""

    @pytest.fixture
    def config(self) -> SegmentationConfig:
        return SegmentationConfig(
            segment_size=64 * 1024,
            segment_threshold=256 * 1024,
            max_message_size=16 * 1024 * 1024,
        )

    def test_segmentation_throughput(self, config: SegmentationConfig):
        """Measure how fast we can segment messages."""
        data = os.urandom(5 * 1024 * 1024)  # 5 MiB

        iterations = 10
        start = time.perf_counter()
        for _ in range(iterations):
            segment_message("bench/segment", data, config)
        elapsed = time.perf_counter() - start

        total_bytes = len(data) * iterations
        throughput_mbps = (total_bytes / elapsed) / (1024 * 1024)

        print(f"\n--- Segmentation Benchmark ---")
        print(f"Message size: {len(data) / (1024*1024):.1f} MiB")
        print(f"Iterations: {iterations}")
        print(f"Total time: {elapsed:.3f}s")
        print(f"Throughput: {throughput_mbps:.1f} MiB/s")

        # Sanity: should be at least 100 MiB/s on modern hardware.
        assert throughput_mbps > 50, f"Segmentation too slow: {throughput_mbps:.1f} MiB/s"

    def test_reassembly_throughput(self, config: SegmentationConfig):
        """Measure how fast we can reassemble messages."""
        data = os.urandom(5 * 1024 * 1024)
        segments = segment_message("bench/reassemble", data, config)

        iterations = 10
        start = time.perf_counter()
        for _ in range(iterations):
            mgr = ReassemblyManager(config)
            for seg in segments:
                mgr.handle_segment(seg)
        elapsed = time.perf_counter() - start

        total_bytes = len(data) * iterations
        throughput_mbps = (total_bytes / elapsed) / (1024 * 1024)

        print(f"\n--- Reassembly Benchmark ---")
        print(f"Message size: {len(data) / (1024*1024):.1f} MiB")
        print(f"Segments per message: {len(segments)}")
        print(f"Iterations: {iterations}")
        print(f"Total time: {elapsed:.3f}s")
        print(f"Throughput: {throughput_mbps:.1f} MiB/s")

        assert throughput_mbps > 50, f"Reassembly too slow: {throughput_mbps:.1f} MiB/s"

    def test_time_to_first_relay(self, config: SegmentationConfig):
        """
        Measure how quickly a relay node can start forwarding.

        With full-message propagation, a relay must receive the entire
        message before forwarding. With segmentation, it can forward
        the first segment immediately.

        This test quantifies the difference.
        """
        data = os.urandom(5 * 1024 * 1024)
        segments = segment_message("bench/relay", data, config)

        # Full message: relay time = time to receive all data.
        # (Simulated as time to hash the full message, since that's
        # the validation step before forwarding.)
        start_full = time.perf_counter()
        _ = hash(data)  # Simulate "received full message"
        full_relay_time = time.perf_counter() - start_full

        # Segmented: relay time = time to receive and verify first segment.
        start_seg = time.perf_counter()
        first_seg = segments[0]
        first_seg.verify_checksum()  # Per-segment verification
        seg_relay_time = time.perf_counter() - start_seg

        print(f"\n--- Time to First Relay ---")
        print(f"Full message relay time: {full_relay_time*1000:.3f}ms")
        print(f"First segment relay time: {seg_relay_time*1000:.3f}ms")
        print(f"Segment is {len(data)/len(first_seg.payload):.0f}× smaller")

    def test_memory_overhead(self, config: SegmentationConfig):
        """Measure per-segment memory overhead from headers/metadata."""
        data = os.urandom(1 * 1024 * 1024)
        segments = segment_message("bench/memory", data, config)

        total_payload = sum(len(s.payload) for s in segments)
        total_metadata = sum(
            len(s.group_id) + len(s.checksum) + len(s.group_hash)
            + len(s.topic_id.encode()) + 8  # 2 ints (index, total)
            for s in segments
        )

        overhead_pct = (total_metadata / total_payload) * 100

        print(f"\n--- Memory Overhead ---")
        print(f"Original data: {len(data)} bytes")
        print(f"Total payload in segments: {total_payload} bytes")
        print(f"Total metadata overhead: {total_metadata} bytes")
        print(f"Overhead: {overhead_pct:.2f}%")
        print(f"Segments: {len(segments)}")

        # Overhead should be < 5% for 64 KiB segments.
        assert overhead_pct < 5, f"Overhead too high: {overhead_pct:.2f}%"
