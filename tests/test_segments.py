"""
Unit tests for the segmentation module.

Tests cover:
    - Basic segmentation of messages at various sizes
    - Segment metadata correctness (group_id, indices, checksums)
    - Edge cases: exact threshold, one-byte-over, max size
    - should_segment() threshold logic
    - Error handling: empty data, oversized data
"""

import hashlib
import os

import pytest

from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import Segment, segment_message, should_segment


class TestShouldSegment:
    """Tests for the should_segment() decision function."""

    def test_below_threshold_returns_false(self):
        data = os.urandom(100)
        assert should_segment(data) is False

    def test_at_threshold_returns_false(self):
        config = SegmentationConfig(segment_threshold=256)
        data = os.urandom(256)
        assert should_segment(data, config) is False

    def test_above_threshold_returns_true(self):
        config = SegmentationConfig(segment_threshold=256, segment_size=64)
        data = os.urandom(257)
        assert should_segment(data, config) is True

    def test_default_threshold(self):
        # Default threshold is 256 KiB.
        small = os.urandom(256 * 1024)
        large = os.urandom(256 * 1024 + 1)
        assert should_segment(small) is False
        assert should_segment(large) is True


class TestSegmentMessage:
    """Tests for the segment_message() function."""

    def test_basic_segmentation(self):
        """A 256-byte message with 64-byte segments → 4 segments."""
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(256)
        segments = segment_message("test/topic", data, config)

        assert len(segments) == 4
        assert all(isinstance(s, Segment) for s in segments)

    def test_segment_indices_are_sequential(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(200)
        segments = segment_message("t", data, config)

        indices = [s.segment_index for s in segments]
        assert indices == list(range(len(segments)))

    def test_all_segments_share_group_id(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(300)
        segments = segment_message("t", data, config)

        group_ids = {s.group_id for s in segments}
        assert len(group_ids) == 1
        assert len(segments[0].group_id) == 16

    def test_total_segments_consistent(self):
        config = SegmentationConfig(
            segment_size=100,
            segment_threshold=50,
            max_message_size=1024,
        )
        data = os.urandom(350)
        segments = segment_message("t", data, config)

        assert len(segments) == 4  # ceil(350/100)
        assert all(s.total_segments == 4 for s in segments)

    def test_per_segment_checksums_valid(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(256)
        segments = segment_message("t", data, config)

        for seg in segments:
            expected = hashlib.sha256(seg.payload).digest()
            assert seg.checksum == expected
            assert seg.verify_checksum() is True

    def test_group_hash_matches_original(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(256)
        expected_hash = hashlib.sha256(data).digest()
        segments = segment_message("t", data, config)

        assert all(s.group_hash == expected_hash for s in segments)

    def test_payloads_reconstruct_original(self):
        """Concatenating segment payloads must equal the original data."""
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(300)
        segments = segment_message("t", data, config)

        reconstructed = b"".join(s.payload for s in segments)
        assert reconstructed == data

    def test_last_segment_may_be_smaller(self):
        config = SegmentationConfig(
            segment_size=100,
            segment_threshold=50,
            max_message_size=1024,
        )
        data = os.urandom(250)
        segments = segment_message("t", data, config)

        assert len(segments[-1].payload) == 50  # 250 % 100 = 50
        assert all(len(s.payload) == 100 for s in segments[:-1])

    def test_exact_multiple_size(self):
        """Message size is exact multiple of segment size."""
        config = SegmentationConfig(
            segment_size=100,
            segment_threshold=50,
            max_message_size=1024,
        )
        data = os.urandom(300)
        segments = segment_message("t", data, config)

        assert len(segments) == 3
        assert all(len(s.payload) == 100 for s in segments)

    def test_topic_id_propagated(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(128)
        segments = segment_message("my/topic/v1", data, config)

        assert all(s.topic_id == "my/topic/v1" for s in segments)

    def test_different_calls_produce_different_group_ids(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=1024,
        )
        data = os.urandom(128)
        segs1 = segment_message("t", data, config)
        segs2 = segment_message("t", data, config)

        assert segs1[0].group_id != segs2[0].group_id

    def test_empty_data_raises(self):
        with pytest.raises(ValueError, match="empty"):
            segment_message("t", b"")

    def test_oversized_data_raises(self):
        config = SegmentationConfig(
            segment_size=64,
            segment_threshold=32,
            max_message_size=256,
        )
        with pytest.raises(ValueError, match="exceeds maximum"):
            segment_message("t", os.urandom(257), config)

    def test_single_segment_for_small_message(self):
        """A message just over the threshold but under segment_size."""
        config = SegmentationConfig(
            segment_size=1024,
            segment_threshold=100,
            max_message_size=4096,
        )
        data = os.urandom(200)
        segments = segment_message("t", data, config)

        assert len(segments) == 1
        assert segments[0].payload == data
        assert segments[0].segment_index == 0
        assert segments[0].total_segments == 1


class TestSegmentDataclass:
    """Tests for Segment serialization helpers."""

    def test_to_dict_roundtrip(self):
        seg = Segment(
            group_id=os.urandom(16),
            segment_index=3,
            total_segments=10,
            payload=b"hello",
            checksum=hashlib.sha256(b"hello").digest(),
            topic_id="test",
            group_hash=os.urandom(32),
        )
        d = seg.to_dict()
        restored = Segment.from_dict(d)
        assert restored == seg

    def test_segment_is_immutable(self):
        seg = Segment(
            group_id=b"\x00" * 16,
            segment_index=0,
            total_segments=1,
            payload=b"x",
            checksum=hashlib.sha256(b"x").digest(),
            topic_id="t",
            group_hash=os.urandom(32),
        )
        with pytest.raises(AttributeError):
            seg.segment_index = 5  # type: ignore[misc]
