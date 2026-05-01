"""
Message segmentation and segment data model.

This module handles the publisher side: splitting a large message into
independently verifiable segments that can be relayed through the gossip
mesh without waiting for full message receipt.

Key design decisions:
    1. group_id is 16 random bytes — collision probability is negligible
       (birthday bound: ~2^64 messages before 50% collision chance).
    2. Each segment carries its own SHA-256 checksum so relay nodes can
       detect corruption without buffering the full message.
    3. group_hash (SHA-256 of the full original message) enables end-to-end
       integrity verification after reassembly.
    4. Segments are self-describing: any segment contains enough metadata
       (group_id, total_segments, topic_id) for a receiver to initialize
       a reassembly buffer, regardless of arrival order.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from gossipsub_segmentation.config import SegmentationConfig

# Reusable default config instance.
_DEFAULT_CONFIG = SegmentationConfig()


@dataclass(frozen=True, slots=True)
class Segment:
    """
    A single segment of a larger message.

    Immutable after creation — segments are passed through the mesh
    without modification. Frozen dataclass ensures this invariant.
    """

    # Unique identifier for the segment group (16 random bytes).
    group_id: bytes

    # 0-indexed position within the group.
    segment_index: int

    # Total number of segments in this group.
    total_segments: int

    # The segment payload (at most config.segment_size bytes).
    payload: bytes

    # SHA-256 digest of `payload` — for per-segment integrity checks
    # at relay nodes without full-message buffering.
    checksum: bytes

    # Topic this message belongs to.
    topic_id: str

    # SHA-256 digest of the full original message — for end-to-end
    # verification after reassembly.
    group_hash: bytes

    def verify_checksum(self) -> bool:
        """Verify that the payload matches its per-segment checksum."""
        return hashlib.sha256(self.payload).digest() == self.checksum

    def to_dict(self) -> dict:
        """Serialize to a dict (useful for protobuf conversion)."""
        return {
            "group_id": self.group_id,
            "segment_index": self.segment_index,
            "total_segments": self.total_segments,
            "payload": self.payload,
            "checksum": self.checksum,
            "topic_id": self.topic_id,
            "group_hash": self.group_hash,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Segment:
        """Deserialize from a dict (useful for protobuf conversion)."""
        return cls(
            group_id=d["group_id"],
            segment_index=d["segment_index"],
            total_segments=d["total_segments"],
            payload=d["payload"],
            checksum=d["checksum"],
            topic_id=d["topic_id"],
            group_hash=d["group_hash"],
        )


def should_segment(
    data: bytes,
    config: SegmentationConfig = _DEFAULT_CONFIG,
) -> bool:
    """
    Determine whether a message should be segmented.

    Returns False for messages at or below the threshold — the overhead
    of segment headers and reassembly bookkeeping isn't justified for
    small messages.
    """
    return len(data) > config.segment_threshold


def segment_message(
    topic_id: str,
    data: bytes,
    config: SegmentationConfig = _DEFAULT_CONFIG,
) -> list[Segment]:
    """
    Split a message into segments.

    Each segment is independently verifiable (per-segment SHA-256 checksum)
    and self-describing (carries group_id, total_segments, topic_id).

    Args:
        topic_id: The pubsub topic this message targets.
        data: The full message payload to segment.
        config: Segmentation parameters.

    Returns:
        List of Segment objects, ordered by segment_index.

    Raises:
        ValueError: If data exceeds config.max_message_size or is empty.
    """
    if not data:
        raise ValueError("Cannot segment empty data")

    if len(data) > config.max_message_size:
        raise ValueError(
            f"Message size {len(data)} exceeds maximum {config.max_message_size}"
        )

    group_id = os.urandom(16)
    group_hash = hashlib.sha256(data).digest()
    seg_size = config.segment_size

    # Build segments in a single pass over the data.
    chunks = [data[i : i + seg_size] for i in range(0, len(data), seg_size)]
    total = len(chunks)

    segments: list[Segment] = []
    for idx, chunk in enumerate(chunks):
        segments.append(
            Segment(
                group_id=group_id,
                segment_index=idx,
                total_segments=total,
                payload=chunk,
                checksum=hashlib.sha256(chunk).digest(),
                topic_id=topic_id,
                group_hash=group_hash,
            )
        )

    return segments
