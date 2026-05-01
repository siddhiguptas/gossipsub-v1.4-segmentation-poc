"""
Tunable parameters for the segmentation extension.

Defaults are chosen to balance latency reduction with memory safety.
All values are configurable per-node — the protocol negotiates based on
the segment headers, not on shared configuration.

Design rationale:
    - SEGMENT_SIZE of 64 KiB matches common MTU-friendly chunk sizes used
      in Ethereum blob propagation research and avoids excessive per-segment
      overhead from protobuf framing (~40 bytes header per segment).
    - THRESHOLD of 256 KiB means we don't fragment small messages — the
      overhead of segment headers + reassembly bookkeeping isn't worth it
      for messages that transfer in <50ms on a typical mesh link.
    - MAX_CONCURRENT_REASSEMBLIES of 128 bounds memory at worst case:
      128 groups × max_message_size ≈ 128 × 16 MiB = 2 GiB (with default
      MAX_MESSAGE_SIZE). In practice, most buffers are partially filled.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SegmentationConfig:
    """Immutable configuration for the segmentation extension."""

    # Maximum payload per segment (bytes).
    # 64 KiB is the sweet spot: large enough to amortize protobuf framing,
    # small enough that a single segment doesn't block the send queue.
    segment_size: int = 64 * 1024

    # Messages smaller than this are sent as-is (no segmentation).
    segment_threshold: int = 256 * 1024

    # Seconds before an incomplete reassembly buffer is garbage-collected.
    # 30s is ~30× the expected propagation time for a 10 MiB message on a
    # well-connected mesh (D=6, ~100ms per hop, ~5 hops).
    reassembly_timeout: float = 30.0

    # Hard cap on concurrent reassembly buffers to prevent memory exhaustion
    # from a segment-flood attack. Each buffer is bounded by max_message_size.
    max_concurrent_reassemblies: int = 128

    # Maximum original message size we'll accept for reassembly.
    # Segments claiming a group_hash for a message larger than this are dropped.
    # 16 MiB covers AI model deltas and state snapshots; adjust per use case.
    max_message_size: int = 16 * 1024 * 1024

    # Maximum number of segments per group. Computed from max_message_size
    # and segment_size, but can be overridden for safety.
    max_segments_per_group: int = 0  # 0 = auto-compute

    def __post_init__(self) -> None:
        if self.segment_size <= 0:
            raise ValueError(f"segment_size must be positive, got {self.segment_size}")
        if self.segment_threshold <= 0:
            raise ValueError("segment_threshold must be positive")
        if self.reassembly_timeout <= 0:
            raise ValueError("reassembly_timeout must be positive")
        if self.max_concurrent_reassemblies <= 0:
            raise ValueError("max_concurrent_reassemblies must be positive")
        if self.max_message_size <= 0:
            raise ValueError("max_message_size must be positive")

        # Auto-compute max segments if not explicitly set.
        if self.max_segments_per_group == 0:
            computed = (self.max_message_size + self.segment_size - 1) // self.segment_size
            # Bypass frozen=True for this one-time initialization.
            object.__setattr__(self, "max_segments_per_group", computed)
