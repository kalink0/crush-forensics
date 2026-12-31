# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""FlatBuffers schemas: the in-memory model and the reader of binary
schemas (.bfbs).

The model mirrors reflection.fbs, the schema of schemas
(https://github.com/google/flatbuffers/blob/master/reflection/reflection.fbs).
A .bfbs is a FlatBuffer of that schema, written by ``flatc -b --schema``;
this module reads it by hand -- the ``flatbuffers`` PyPI package ships no
reflection classes. It is recognised by its content (the ``BFBS``
file_identifier at bytes 4-7), not by its name.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .status import Status
from .wire import (
    SCALAR_FORMATS,
    OutOfBounds,
    TableError,
    VTable,
    fits,
    read_scalar,
    read_u32,
    read_vtable,
    string_at,
    vector_at,
)

# reflection.fbs BaseType, in declaration order (the stored byte is the index).
BASE_TYPES = (
    "None", "UType", "Bool", "Byte", "UByte", "Short", "UShort", "Int", "UInt",
    "Long", "ULong", "Float", "Double", "String", "Vector", "Obj", "Union",
    "Array", "Vector64",
)
SCALARS = frozenset(SCALAR_FORMATS)

BFBS_IDENTIFIER = b"BFBS"


class SchemaError(Exception):
    """A binary schema couldn't be read or understood; *status* says why."""

    def __init__(self, status: Status) -> None:
        super().__init__(f"{status.code}: {status.detail}" if status.detail else status.code)
        self.status = status


def is_bfbs(data: bytes) -> bool:
    """Whether *data* carries the BFBS file_identifier at bytes 4-7."""
    return len(data) >= 8 and data[4:8] == BFBS_IDENTIFIER


# ---------------------------------------------------------------------------
# Schema model (mirrors reflection.fbs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Type:
    base_type: str
    element: str = "None"
    index: int = -1
    fixed_length: int = 0
    base_size: int = 4
    element_size: int = 0


@dataclass(frozen=True)
class Field:
    name: str
    type: Type
    id: int
    offset: int
    default_integer: int = 0
    default_real: float = 0.0
    deprecated: bool = False
    required: bool = False
    optional: bool = False
    offset64: bool = False
    attributes: dict[str, str] = field(default_factory=dict, hash=False)

    @property
    def slot(self) -> int:
        """The vtable slot of a table field (its vtable offset 4 + 2·slot)."""
        return (self.offset - 4) // 2


@dataclass(frozen=True)
class Object:
    name: str
    fields: tuple[Field, ...]
    is_struct: bool
    minalign: int
    bytesize: int
    attributes: dict[str, str] = field(default_factory=dict, hash=False)

    def field_named(self, name: str) -> Field | None:
        return next((f for f in self.fields if f.name == name), None)


@dataclass(frozen=True)
class EnumVal:
    name: str
    value: int
    union_type: Type | None


@dataclass(frozen=True)
class Enum:
    name: str
    values: tuple[EnumVal, ...]
    is_union: bool
    underlying_type: Type
    attributes: dict[str, str] = field(default_factory=dict, hash=False)

    def value_named(self, value: int) -> EnumVal | None:
        return next((v for v in self.values if v.value == value), None)


@dataclass
class Schema:
    objects: list[Object]
    enums: list[Enum]
    file_ident: str
    file_ext: str
    root_table: str | None
    # Where the schema came from and how, for the caller to fill in: the
    # file name, and the compiler that wrote the .bfbs (None: not known --
    # a .bfbs doesn't record it), with the compiler's own messages.
    source_name: str = ""
    compiled_by: str | None = None
    compiler_messages: str = ""

    def object_named(self, name: str) -> Object | None:
        return next((o for o in self.objects if o.name == name), None)

    def table_names(self) -> list[str]:
        """Every table (structs can't be a buffer's root), sorted."""
        return sorted(o.name for o in self.objects if not o.is_struct)


# ---------------------------------------------------------------------------
# .bfbs reader (reflection.fbs, read by hand)
# ---------------------------------------------------------------------------


class _BfbsError(Exception):
    pass


class _T:
    """One table of the .bfbs, with reflection.fbs field access by slot."""

    def __init__(self, buf: bytes, pos: int) -> None:
        try:
            self.vt: VTable = read_vtable(buf, pos)
        except TableError as exc:
            raise _BfbsError(f"table at {pos:#x}: {exc.code}") from exc
        self.buf = buf
        self.pos = pos

    def _at(self, slot: int) -> int | None:
        if slot >= len(self.vt.slots) or not self.vt.slots[slot]:
            return None
        return self.pos + self.vt.slots[slot]

    def scalar(self, slot: int, base_type: str, default: Any) -> Any:
        at = self._at(slot)
        if at is None:
            return default
        try:
            return read_scalar(self.buf, at, base_type)
        except OutOfBounds as exc:
            raise _BfbsError(str(exc)) from exc

    def _target(self, slot: int) -> int | None:
        at = self._at(slot)
        if at is None:
            return None
        if not fits(self.buf, at, 4):
            raise _BfbsError(f"offset at {at:#x} out of bounds")
        value = read_u32(self.buf, at)
        if value == 0 or at + value >= len(self.buf):
            raise _BfbsError(f"offset at {at:#x} points outside the file")
        return at + value

    def string(self, slot: int, default: str | None = None) -> str | None:
        target = self._target(slot)
        if target is None:
            return default
        span = string_at(self.buf, target)
        if span is None:
            raise _BfbsError(f"string at {target:#x} invalid")
        try:
            return self.buf[span[0]:span[1]].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _BfbsError(f"string at {target:#x} not UTF-8") from exc

    def table(self, slot: int) -> _T | None:
        target = self._target(slot)
        return None if target is None else _T(self.buf, target)

    def tables(self, slot: int) -> list[_T]:
        target = self._target(slot)
        if target is None:
            return []
        fit = vector_at(self.buf, target, 4)
        if fit is None:
            raise _BfbsError(f"vector at {target:#x} invalid")
        count, data, _end = fit
        out: list[_T] = []
        for i in range(count):
            at = data + 4 * i
            value = read_u32(self.buf, at)
            if value == 0 or at + value >= len(self.buf):
                raise _BfbsError(f"vector element at {at:#x} points outside the file")
            out.append(_T(self.buf, at + value))
        return out


def _base_type(code: int) -> str:
    if not 0 <= code < len(BASE_TYPES):
        raise _BfbsError(f"unknown base type {code}")
    return BASE_TYPES[code]


def _read_type(t: _T | None) -> Type:
    if t is None:
        raise _BfbsError("required type missing")
    return Type(
        base_type=_base_type(t.scalar(0, "Byte", 0)),
        element=_base_type(t.scalar(1, "Byte", 0)),
        index=t.scalar(2, "Int", -1),
        fixed_length=t.scalar(3, "UShort", 0),
        base_size=t.scalar(4, "UInt", 4),
        element_size=t.scalar(5, "UInt", 0),
    )


def _read_attributes(t: _T, slot: int) -> dict[str, str]:
    return {kv.string(0) or "": kv.string(1) or "" for kv in t.tables(slot)}


def _required_string(t: _T, slot: int, what: str) -> str:
    value = t.string(slot)
    if value is None:
        raise _BfbsError(f"{what} without a name")
    return value


def read_bfbs(data: bytes) -> Schema:
    """The schema stored in *data*, a reflection.fbs buffer (.bfbs); raises
    SchemaError with the status."""
    if not is_bfbs(data):
        raise SchemaError(Status("schema.not_bfbs"))
    try:
        root = _T(data, read_u32(data, 0))
        objects: list[Object] = []
        for o in root.tables(0):
            fields = []
            for f in o.tables(1):
                fields.append(Field(
                    name=_required_string(f, 0, "field"),
                    type=_read_type(f.table(1)),
                    id=f.scalar(2, "UShort", 0),
                    offset=f.scalar(3, "UShort", 0),
                    default_integer=f.scalar(4, "Long", 0),
                    default_real=f.scalar(5, "Double", 0.0),
                    deprecated=bool(f.scalar(6, "Bool", 0)),
                    required=bool(f.scalar(7, "Bool", 0)),
                    optional=bool(f.scalar(11, "Bool", 0)),
                    offset64=bool(f.scalar(13, "Bool", 0)),
                    attributes=_read_attributes(f, 9),
                ))
            objects.append(Object(
                name=_required_string(o, 0, "object"),
                fields=tuple(sorted(fields, key=lambda f: (f.id, f.name))),
                is_struct=bool(o.scalar(2, "Bool", 0)),
                minalign=o.scalar(3, "Int", 0),
                bytesize=o.scalar(4, "Int", 0),
                attributes=_read_attributes(o, 5),
            ))
        enums: list[Enum] = []
        for e in root.tables(1):
            values = []
            for v in e.tables(1):
                union_type = v.table(3)
                values.append(EnumVal(
                    name=_required_string(v, 0, "enum value"),
                    value=v.scalar(1, "Long", 0),
                    union_type=_read_type(union_type) if union_type is not None else None,
                ))
            enums.append(Enum(
                name=_required_string(e, 0, "enum"),
                values=tuple(values),
                is_union=bool(e.scalar(2, "Bool", 0)),
                underlying_type=_read_type(e.table(3)),
                attributes=_read_attributes(e, 4),
            ))
        root_table = root.table(4)
        schema = Schema(
            objects=objects,
            enums=enums,
            file_ident=root.string(2) or "",
            file_ext=root.string(3) or "",
            root_table=_required_string(root_table, 0, "root table") if root_table else None,
        )
    except _BfbsError as exc:
        raise SchemaError(Status("schema.bfbs_invalid", detail=str(exc))) from exc
    for obj in schema.objects:
        for fld in obj.fields:
            _check_index(schema, fld, fld.type.index, fld.type.base_type)
    if not schema.table_names():
        raise SchemaError(Status("schema.no_tables"))
    return schema


def _check_index(schema: Schema, f: Field, index: int, base_type: str) -> None:
    elem = f.type.element
    if base_type == "Obj" or (base_type in ("Vector", "Vector64", "Array") and elem == "Obj"):
        if not 0 <= index < len(schema.objects):
            raise SchemaError(Status(
                "schema.bfbs_invalid", detail=f"field {f.name}: object index {index}"
            ))
    elif base_type in ("Union", "UType") or (
        base_type in ("Vector", "Vector64") and elem in ("Union", "UType")
    ):
        if not 0 <= index < len(schema.enums):
            raise SchemaError(Status(
                "schema.bfbs_invalid", detail=f"field {f.name}: enum index {index}"
            ))
