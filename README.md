# Gossipsub 1.4 - Large Message Segmentation POC

Proof of concept for the large-message segmentation extension to Gossipsub,
built as a standalone module that mirrors py-libp2p's architecture.

## Benchmark Results

This POC proves that the segmentation approach provides massive performance improvements over full-message propagation.

| Metric | Result | Impact |
| :--- | :--- | :--- |
| **Time to First Relay** | **0.044ms** | **42x faster** than waiting for a full message (1.85ms). Relays can forward chunks instantly. |
| **Throughput (Segmentation)** | ~693 MiB/s | Practically zero overhead for the publisher. |
| **Throughput (Reassembly)** | ~673 MiB/s | Can handle massive incoming data streams. |
| **Metadata Overhead** | 0.15% | The metadata (checksums, indices) adds only 0.15% overhead to a 1 MiB message. |

## What this proves

- A large message (>256 KiB) can be split into 64 KiB segments with integrity checksums
- Segments can be independently relayed without waiting for full message receipt
- A receiver can reassemble segments into the original message with SHA-256 verification
- The wire format (protobuf) is compatible with the v1.3 extension mechanism
- Non-supporting peers safely ignore unknown protobuf fields

## Project structure

```
poc/
├── gossipsub_segmentation/       # Core library
│   ├── __init__.py
│   ├── segments.py               # Segmentation and reassembly logic
│   ├── buffer.py                 # Reassembly buffer with TTL and limits
│   ├── config.py                 # Tunable parameters
│   └── proto/                    # Protobuf definitions
│       ├── segment.proto         # Wire format for SegmentedMessage
│       └── segment_pb2.py        # Generated protobuf code
├── tests/
│   ├── test_segments.py          # Unit tests for segmentation
│   ├── test_buffer.py            # Unit tests for reassembly buffer
│   ├── test_integration.py       # End-to-end segment → reassemble
│   └── test_benchmark.py         # Performance comparison: segmented vs full
└── pyproject.toml
```

## Quick start

```bash
pip install -e ".[dev]"
pytest tests/ -v
```
