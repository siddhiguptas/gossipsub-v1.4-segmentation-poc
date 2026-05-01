"""
Unit tests for the reassembly buffer and manager.

Tests cover:
    - Basic reassembly from ordered and unordered segments
    - Duplicate segment handling
    - Checksum failure detection
    - Buffer expiry / garbage collection
    - Buffer count limits (DoS protection)
    - Invalid metadata rejection
    - Group hash integrity verification
    - Stats tracking
"""

import hashlib
import os
import time

import pytest

from gossipsub_segmentation.buffer import (
    ReassemblyBuffer,
    ReassemblyManager,
    ReassemblyStats,
    SegmentResult,
)
from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import Segment, segment_message


def _make_config(**kwargs) -> SegmentationConfig:
    """Helper to create a config with small sizes for testing."""
    defaults = {
        "segment_size": 64,
        "segment_threshold": 32,
        "max_message_size": 4096,
        "reassembly_timeout": 5.0,
        "max_concurrent_reassemblies": 10,
    }
    defaults.update(kwargs)
    return SegmentationConfig(**defaults)


def _make_segments(
    data: bytes | None = None,
    topic: str = "test/topic",
    config: SegmentationConfig | None = None,
) -> list[Segment]:
    """Helper to create segments from data."""
    if config is None:
        config = _make_config()
    if data is None:
        data = os.urandom(200)
    return segment_message(topic, data, config)


class TestReassemblyBuffer:
    """Tests for the ReassemblyBuffer dataclass."""

    def test_basic_reassembly(self):
        data = os.urandom(200)
        config = _make_config()
        segments = segment_message("t", data, config)

        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="t",
            group_hash=segments[0].group_hash,
        )

        for seg in segments:
            result = buf.add_segment(seg)
            assert result in (SegmentResult.ACCEPTED, SegmentResult.COMPLETED)

        assert buf.is_complete
        assert buf.reassemble() == data

    def test_out_of_order_reassembly(self):
        """Segments arriving in random order still reassemble correctly."""
        data = os.urandom(300)
        config = _make_config()
        segments = segment_message("t", data, config)

        import random
        shuffled = list(segments)
        random.shuffle(shuffled)

        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="t",
            group_hash=segments[0].group_hash,
        )

        for seg in shuffled:
            buf.add_segment(seg)

        assert buf.is_complete
        assert buf.reassemble() == data

    def test_duplicate_segment_returns_duplicate(self):
        segments = _make_segments()
        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        result1 = buf.add_segment(segments[0])
        assert result1 == SegmentResult.ACCEPTED

        result2 = buf.add_segment(segments[0])
        assert result2 == SegmentResult.DUPLICATE

    def test_bad_checksum_rejected(self):
        segments = _make_segments()

        # Corrupt the checksum.
        bad_seg = Segment(
            group_id=segments[0].group_id,
            segment_index=segments[0].segment_index,
            total_segments=segments[0].total_segments,
            payload=segments[0].payload,
            checksum=b"\x00" * 32,  # Wrong checksum
            topic_id=segments[0].topic_id,
            group_hash=segments[0].group_hash,
        )

        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        result = buf.add_segment(bad_seg)
        assert result == SegmentResult.CHECKSUM_FAILED

    def test_wrong_group_id_rejected(self):
        segments = _make_segments()
        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        wrong_seg = Segment(
            group_id=os.urandom(16),  # Different group
            segment_index=0,
            total_segments=segments[0].total_segments,
            payload=segments[0].payload,
            checksum=segments[0].checksum,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        result = buf.add_segment(wrong_seg)
        assert result == SegmentResult.REJECTED

    def test_missing_indices(self):
        segments = _make_segments()
        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        # Add only first segment.
        buf.add_segment(segments[0])

        missing = buf.missing_indices
        assert 0 not in missing
        assert len(missing) == segments[0].total_segments - 1

    def test_progress_tracking(self):
        segments = _make_segments()
        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )

        assert buf.progress == 0.0

        buf.add_segment(segments[0])
        assert buf.progress == pytest.approx(1.0 / len(segments))

    def test_reassemble_incomplete_raises(self):
        segments = _make_segments()
        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="test/topic",
            group_hash=segments[0].group_hash,
        )
        buf.add_segment(segments[0])

        with pytest.raises(ValueError, match="missing"):
            buf.reassemble()

    def test_tampered_payload_fails_group_hash(self):
        """If a segment's payload is altered (but checksum matches the altered
        payload), reassembly should fail the group_hash check."""
        data = os.urandom(200)
        config = _make_config()
        segments = segment_message("t", data, config)

        # Create a segment with altered payload but correct per-segment checksum.
        altered_payload = os.urandom(len(segments[0].payload))
        altered_seg = Segment(
            group_id=segments[0].group_id,
            segment_index=0,
            total_segments=segments[0].total_segments,
            payload=altered_payload,
            checksum=hashlib.sha256(altered_payload).digest(),
            topic_id="t",
            group_hash=segments[0].group_hash,  # Still claims original hash
        )

        buf = ReassemblyBuffer(
            group_id=segments[0].group_id,
            total_segments=segments[0].total_segments,
            topic_id="t",
            group_hash=segments[0].group_hash,
        )

        buf.add_segment(altered_seg)
        for seg in segments[1:]:
            buf.add_segment(seg)

        assert buf.is_complete
        with pytest.raises(ValueError, match="Integrity check failed"):
            buf.reassemble()


class TestReassemblyManager:
    """Tests for the ReassemblyManager."""

    def test_full_reassembly_flow(self):
        data = os.urandom(200)
        config = _make_config()
        segments = segment_message("t", data, config)

        mgr = ReassemblyManager(config)

        for seg in segments[:-1]:
            result, msg = mgr.handle_segment(seg)
            assert result == SegmentResult.ACCEPTED
            assert msg is None

        # Last segment completes the group.
        result, msg = mgr.handle_segment(segments[-1])
        assert result == SegmentResult.COMPLETED
        assert msg == data

    def test_buffer_count_limit(self):
        config = _make_config(max_concurrent_reassemblies=3)
        mgr = ReassemblyManager(config)

        # Create 3 groups (each with 1 segment delivered).
        for _ in range(3):
            segs = _make_segments(config=config)
            result, _ = mgr.handle_segment(segs[0])
            assert result == SegmentResult.ACCEPTED

        assert mgr.active_buffer_count == 3

        # 4th group should be rejected.
        segs = _make_segments(config=config)
        result, _ = mgr.handle_segment(segs[0])
        assert result == SegmentResult.REJECTED

    def test_expired_buffers_evicted(self):
        config = _make_config(reassembly_timeout=0.01)  # 10ms timeout
        mgr = ReassemblyManager(config)

        segs = _make_segments(config=config)
        mgr.handle_segment(segs[0])

        assert mgr.active_buffer_count == 1

        time.sleep(0.05)  # Wait for expiry

        # Next segment from a new group triggers lazy GC.
        new_segs = _make_segments(config=config)
        mgr.handle_segment(new_segs[0])

        # Old buffer should be evicted, new one created.
        assert mgr.active_buffer_count == 1
        assert mgr.stats.groups_expired == 1

    def test_completed_group_deduplication(self):
        """Segments from a completed group are ignored."""
        data = os.urandom(200)
        config = _make_config()
        segments = segment_message("t", data, config)

        mgr = ReassemblyManager(config)

        for seg in segments:
            mgr.handle_segment(seg)

        # Send the first segment again — should be deduplicated.
        result, msg = mgr.handle_segment(segments[0])
        assert result == SegmentResult.DUPLICATE
        assert msg is None

    def test_invalid_metadata_rejected(self):
        config = _make_config()
        mgr = ReassemblyManager(config)

        # Segment with wrong group_id length.
        bad_seg = Segment(
            group_id=b"\x00" * 8,  # Should be 16 bytes
            segment_index=0,
            total_segments=1,
            payload=b"x",
            checksum=hashlib.sha256(b"x").digest(),
            topic_id="t",
            group_hash=os.urandom(32),
        )

        result, _ = mgr.handle_segment(bad_seg)
        assert result == SegmentResult.REJECTED

    def test_segment_index_out_of_bounds_rejected(self):
        config = _make_config()
        mgr = ReassemblyManager(config)

        bad_seg = Segment(
            group_id=os.urandom(16),
            segment_index=5,  # Out of bounds for total_segments=3
            total_segments=3,
            payload=b"x",
            checksum=hashlib.sha256(b"x").digest(),
            topic_id="t",
            group_hash=os.urandom(32),
        )

        result, _ = mgr.handle_segment(bad_seg)
        assert result == SegmentResult.REJECTED

    def test_oversized_segment_rejected(self):
        config = _make_config(segment_size=64)
        mgr = ReassemblyManager(config)

        bad_seg = Segment(
            group_id=os.urandom(16),
            segment_index=0,
            total_segments=1,
            payload=os.urandom(65),  # Exceeds segment_size
            checksum=hashlib.sha256(os.urandom(65)).digest(),
            topic_id="t",
            group_hash=os.urandom(32),
        )

        result, _ = mgr.handle_segment(bad_seg)
        assert result == SegmentResult.REJECTED

    def test_too_many_segments_per_group_rejected(self):
        config = _make_config(max_message_size=128, segment_size=64)
        # max_segments_per_group = ceil(128/64) = 2
        mgr = ReassemblyManager(config)

        bad_seg = Segment(
            group_id=os.urandom(16),
            segment_index=0,
            total_segments=100,  # Way more than allowed
            payload=os.urandom(32),
            checksum=hashlib.sha256(os.urandom(32)).digest(),
            topic_id="t",
            group_hash=os.urandom(32),
        )

        result, _ = mgr.handle_segment(bad_seg)
        assert result == SegmentResult.REJECTED

    def test_get_missing_indices(self):
        config = _make_config()
        segments = _make_segments(config=config)
        mgr = ReassemblyManager(config)

        mgr.handle_segment(segments[0])

        missing = mgr.get_missing_indices(segments[0].group_id)
        assert missing is not None
        assert 0 not in missing
        assert len(missing) == segments[0].total_segments - 1

    def test_get_missing_indices_unknown_group(self):
        config = _make_config()
        mgr = ReassemblyManager(config)

        assert mgr.get_missing_indices(os.urandom(16)) is None

    def test_stats_tracking(self):
        data = os.urandom(200)
        config = _make_config()
        segments = segment_message("t", data, config)

        mgr = ReassemblyManager(config)

        for seg in segments:
            mgr.handle_segment(seg)

        stats = mgr.stats
        assert stats.groups_started == 1
        assert stats.groups_completed == 1
        assert stats.segments_accepted == len(segments)
        assert stats.bytes_reassembled == len(data)
        assert stats.duplicates == 0
        assert stats.rejected == 0

    def test_reset_clears_state(self):
        config = _make_config()
        mgr = ReassemblyManager(config)

        segs = _make_segments(config=config)
        mgr.handle_segment(segs[0])

        mgr.reset()
        assert mgr.active_buffer_count == 0
        assert mgr.stats.groups_started == 0

    def test_force_cleanup(self):
        config = _make_config(reassembly_timeout=0.01)
        mgr = ReassemblyManager(config)

        segs = _make_segments(config=config)
        mgr.handle_segment(segs[0])

        time.sleep(0.05)

        evicted = mgr.cleanup()
        assert evicted == 1
        assert mgr.active_buffer_count == 0
