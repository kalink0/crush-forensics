# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""FlatBuffers decoder (schema-less and against a binary schema) -- see
README.md. Stdlib only."""
from __future__ import annotations

from .bfbs import (
    Enum,
    EnumVal,
    Field,
    Object,
    Schema,
    SchemaError,
    Type,
    is_bfbs,
    read_bfbs,
)
from .readings import Interpretation, ScalarReadings, interpret_scalar
from .schema import decode_with_schema, type_text, typed_element_values
from .schemaless import SCALAR_WIDTHS, decode_buffer, root_candidates
from .status import Status

__all__ = [
    "SCALAR_WIDTHS",
    "Enum",
    "EnumVal",
    "Field",
    "Interpretation",
    "Object",
    "ScalarReadings",
    "Schema",
    "SchemaError",
    "Status",
    "Type",
    "decode_buffer",
    "decode_with_schema",
    "interpret_scalar",
    "is_bfbs",
    "read_bfbs",
    "root_candidates",
    "type_text",
    "typed_element_values",
]
