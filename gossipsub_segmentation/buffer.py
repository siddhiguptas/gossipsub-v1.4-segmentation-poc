"""
Reassembly buffer and manager for incoming segments.

This module handles the receiver side: collecting segments, detecting
missing pieces, verifying integrity, and reassembling the full message.

Security considerations addressed here:
    1. Buffer count limit — prevents segment-flood DoS by capping
       concurrent reassembly buffers (configurable, default 128).
    2. Per-segment checksum verification — corrupted segments are
       rejected immediately at the relay, not at reassembly time.
    3. Total-segments cap — a malicious peer claiming total_segments=2^32
       would allocate a huge tracking dict; we cap at max_segments_per_group.
    4. TTL-based garbage collection — incomplete buffers are evicted after
       reassembly_timeout to prevent memory leaks from lost segments.
    5. Group hash verification — after reassembly, the full message's
       SHA-256 is verified against the group_hash from the segment headers.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum, auto

from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import Segment


class SegmentResult(Enum):
    """Result of adding a segment to a reassembly buffer."""

    ACCEPTED = auto()        # Segment stored successfully
    COMPLETED = auto()       # This segment completed the group
    DUPLICATE = auto()       # Segment index already received
    CHECKSUM_FAILED = auto() # Per-segment checksum mismatch
    REJECTED = auto()        # Rejected (buffer full, bad metadata, etc.)


@dataclass
class ReassemblyBuffer:
    """
    Collects segments for a single message group and reassembles them.

    Each buffer is identified by group_id. Segments can arrive in any
    order — the buffer tracks which indices have been received and
    reassembles once all segments are present.
    """

    group_id: bytes
    total_segments: int
    topic_id: str
    group_hash: bytes
    created_at: float = field(default_factory=time.monotonic)

    # segment_index -> payload bytes
    _segments: dict[int, bytes] = field(default_factory=dict, repr=False)

    @property
    def received_count(self) -> int:
        """Number of segments received so far."""
        return len(self._segments)

    @property
    def is_complete(self) -> bool:
        """True when all segments have been received."""
        return self.received_count == self.total_segments

    @property
    def missing_indices(self) -> list[int]:
        """List of segment indices we haven't received yet."""
        return [i for i in range(self.total_segments) if i not in self._segments]

    @property
    def progress(self) -> float:
        """Reassembly progress as a fraction [0.0, 1.0]."""
        if self.total_segments == 0:
            return 0.0
        return self.received_count / self.total_segments

    def add_segment(self, segment: Segment) -> SegmentResult:
        """
        Add a segment to this buffer.

        Performs per-segment checksum verification before accepting.
        Returns the result status.
        """
        # Validate segment belongs to this group.
        if segment.group_id != self.group_id:
            return SegmentResult.REJECTED

        # Validate segment metadata consistency.
        if segment.total_segments != self.total_segments:
            return SegmentResult.REJECTED

        if segment.topic_id != self.topic_id:
            return SegmentResult.REJECTED

        # Validate segment index bounds.
        if segment.segment_index < 0 or segment.segment_index >= self.total_segments:
            return SegmentResult.REJECTED

        # Check for duplicate.
        if segment.segment_index in self._segments:
            return SegmentResult.DUPLICATE

        # Per-segment integrity check.
        if not segment.verify_checksum():
            return SegmentResult.CHECKSUM_FAILED

        # Accept the segment.
        self._segments[segment.segment_index] = segment.payload

        if self.is_complete:
            return SegmentResult.COMPLETED

        return SegmentResult.ACCEPTED

    def reassemble(self) -> bytes:
        """
        Reconstruct the full message from collected segments.

        Raises ValueError if incomplete or if the reassembled message
        fails the group hash integrity check.
        """
        if not self.is_complete:
            raise ValueError(
                f"Cannot reassemble: {len(self.missing_indices)} segments missing "
                f"(indices: {self.missing_indices[:10]})"
            )

        # Concatenate in order.
        full_message = b"".join(
            self._segments[i] for i in range(self.total_segments)
        )

        # End-to-end integrity verification.
        actual_hash = hashlib.sha256(full_message).digest()
        if actual_hash != self.group_hash:
            raise ValueError(
                "Integrity check failed: reassembled message hash does not match "
                "group_hash from segment headers"
            )

        return full_message

    def is_expired(self, timeout: float) -> bool:
        """Check if this buffer has exceeded the reassembly timeout."""
        return (time.monotonic() - self.created_at) > timeout


class ReassemblyManager:
    """
    Manages multiple concurrent reassembly buffers.

    This is the entry point for the receiving side of the segmentation
    extension. It handles:
        - Creating new buffers on first segment of a group
        - Routing segments to the correct buffer
        - Enforcing buffer count and timeout limits
        - Garbage collection of expired buffers

    Thread safety: This class is NOT thread-safe. In py-libp2p's async
    architecture, it is accessed from the single event loop, so no locking
    is needed.
    """

    def __init__(self, config: SegmentationConfig | None = None) -> None:
        self._config = config or SegmentationConfig()
        self._buffers: dict[bytes, ReassemblyBuffer] = {}
        self._completed_groups: set[bytes] = set()
        self._stats = ReassemblyStats()

    @property
    def active_buffer_count(self) -> int:
        """Number of currently active reassembly buffers."""
        return len(self._buffers)

    @property
    def stats(self) -> ReassemblyStats:
        """Read-only access to reassembly statistics."""
        return self._stats

    def handle_segment(self, segment: Segment) -> tuple[SegmentResult, bytes | None]:
        """
        Process an incoming segment.

        Returns a (result, data) tuple:
            - (COMPLETED, full_message_bytes) when reassembly succeeds
            - (ACCEPTED, None) when segment is stored, more needed
            - (DUPLICATE, None) when segment was already received
            - (CHECKSUM_FAILED, None) when per-segment integrity fails
            - (REJECTED, None) when segment is dropped (limits, bad metadata)

        This method also performs lazy garbage collection of expired buffers.
        """
        # Skip groups we've already completed (late duplicates).
        if segment.group_id in self._completed_groups:
            self._stats.duplicates += 1
            return SegmentResult.DUPLICATE, None

        # Validate segment metadata before buffer lookup/creation.
        if not self._validate_segment_metadata(segment):
            self._stats.rejected += 1
            return SegmentResult.REJECTED, None

        # Lazy GC: evict expired buffers before potentially creating new ones.
        self._evict_expired()

        # Get or create the reassembly buffer for this group.
        buf = self._buffers.get(segment.group_id)
        if buf is None:
            # Check buffer count limit before creating.
            if len(self._buffers) >= self._config.max_concurrent_reassemblies:
                self._stats.rejected += 1
                return SegmentResult.REJECTED, None

            buf = ReassemblyBuffer(
                group_id=segment.group_id,
                total_segments=segment.total_segments,
                topic_id=segment.topic_id,
                group_hash=segment.group_hash,
            )
            self._buffers[segment.group_id] = buf
            self._stats.groups_started += 1

        # Add segment to the buffer.
        result = buf.add_segment(segment)

        if result == SegmentResult.COMPLETED:
            return self._complete_reassembly(buf)

        if result == SegmentResult.CHECKSUM_FAILED:
            self._stats.checksum_failures += 1

        if result == SegmentResult.DUPLICATE:
            self._stats.duplicates += 1

        if result == SegmentResult.ACCEPTED:
            self._stats.segments_accepted += 1

        return result, None

    def get_missing_indices(self, group_id: bytes) -> list[int] | None:
        """
        Get the list of missing segment indices for a group.

        Returns None if the group is not being tracked.
        Useful for IWANT-style recovery requests.
        """
        buf = self._buffers.get(group_id)
        if buf is None:
            return None
        return buf.missing_indices

    def get_progress(self, group_id: bytes) -> float | None:
        """Get reassembly progress for a group, or None if not tracked."""
        buf = self._buffers.get(group_id)
        if buf is None:
            return None
        return buf.progress

    def cleanup(self) -> int:
        """
        Force garbage collection of all expired buffers.

        Returns the number of buffers evicted.
        """
        return self._evict_expired()

    def reset(self) -> None:
        """Clear all state. Used for testing."""
        self._buffers.clear()
        self._completed_groups.clear()
        self._stats = ReassemblyStats()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _validate_segment_metadata(self, segment: Segment) -> bool:
        """Reject segments with obviously invalid metadata."""
        if segment.total_segments <= 0:
            return False
        if segment.total_segments > self._config.max_segments_per_group:
            return False
        if segment.segment_index < 0 or segment.segment_index >= segment.total_segments:
            return False
        if not segment.group_id or len(segment.group_id) != 16:
            return False
        if not segment.topic_id:
            return False
        if len(segment.checksum) != 32:  # SHA-256
            return False
        if len(segment.group_hash) != 32:
            return False
        if len(segment.payload) > self._config.segment_size:
            return False
        return True

    def _complete_reassembly(
        self, buf: ReassemblyBuffer
    ) -> tuple[SegmentResult, bytes | None]:
        """Finalize reassembly: verify, clean up, return data."""
        try:
            full_message = buf.reassemble()
        except ValueError:
            # Group hash mismatch — the message was tampered with.
            self._stats.integrity_failures += 1
            del self._buffers[buf.group_id]
            return SegmentResult.REJECTED, None

        # Success — clean up and record.
        del self._buffers[buf.group_id]
        self._completed_groups.add(buf.group_id)
        self._stats.groups_completed += 1
        self._stats.segments_accepted += 1
        self._stats.bytes_reassembled += len(full_message)

        # Bound the completed set to prevent unbounded growth.
        if len(self._completed_groups) > 10_000:
            # Keep the most recent half. This is a simple eviction strategy;
            # in production, use a TTL-based set or LRU cache.
            to_remove = list(self._completed_groups)[: 5_000]
            for gid in to_remove:
                self._completed_groups.discard(gid)

        return SegmentResult.COMPLETED, full_message

    def _evict_expired(self) -> int:
        """Remove buffers that have exceeded the reassembly timeout."""
        timeout = self._config.reassembly_timeout
        expired = [
            gid
            for gid, buf in self._buffers.items()
            if buf.is_expired(timeout)
        ]
        for gid in expired:
            del self._buffers[gid]
            self._stats.groups_expired += 1
        return len(expired)


@dataclass
class ReassemblyStats:
    """Observable metrics for the reassembly manager."""

    groups_started: int = 0
    groups_completed: int = 0
    groups_expired: int = 0
    segments_accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    checksum_failures: int = 0
    integrity_failures: int = 0
    bytes_reassembled: int = 0
