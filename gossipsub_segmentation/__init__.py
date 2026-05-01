"""
Gossipsub 1.4 Large Message Segmentation Extension — Proof of Concept.

This package provides transport-layer message segmentation and reassembly
for the Gossipsub pubsub protocol. It is designed to integrate with
py-libp2p's extension mechanism (v1.3 ControlExtensions).

Architecture:
    Application
        │
        ▼
    segments.segment_message()  ──► produces Segment objects
        │
        ▼
    Wire (protobuf SegmentedMessage in RPC)
        │
        ▼
    buffer.ReassemblyBuffer     ──► collects segments, verifies, reassembles
        │
        ▼
    Application receives full message
"""

from gossipsub_segmentation.config import SegmentationConfig
from gossipsub_segmentation.segments import (
    Segment,
    segment_message,
    should_segment,
)
from gossipsub_segmentation.buffer import ReassemblyBuffer, ReassemblyManager

__all__ = [
    "Segment",
    "SegmentationConfig",
    "ReassemblyBuffer",
    "ReassemblyManager",
    "segment_message",
    "should_segment",
]

__version__ = "0.1.0"
