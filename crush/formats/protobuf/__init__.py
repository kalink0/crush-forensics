# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Schema-less Protobuf decoder -- see README.md. Stdlib only."""
from __future__ import annotations

from .interp import Interpretation, interpret_fixed32, interpret_fixed64, interpret_varint
from .message import MAX_DEPTH, PREVIEW_BYTES, decode_message
from .status import Status
from .wire import read_varint

__all__ = [
    "MAX_DEPTH",
    "PREVIEW_BYTES",
    "Interpretation",
    "Status",
    "decode_message",
    "interpret_fixed32",
    "interpret_fixed64",
    "interpret_varint",
    "read_varint",
]
