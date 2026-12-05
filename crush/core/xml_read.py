# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""How the XML parser, the ABX parser and the XML text form of a BLOB read
XML with lxml. Two readers parse on their own: XMP fields in images and
media (xml.etree; entity references resolved) and the UFDX reader (lxml
with the same settings). Neither reports libxml2's limits as such.

- Entity references are kept as they are written (resolve_entities=False,
  as the UFD reader does): the tree shows ``&name;``, and the value the
  document's internal DTD subset declares for it is read separately
  (declared_entities). libxml2 always replaces entity references inside
  attribute values; those show the replacement text.
- No network access, and libxml2's default limits (no huge_tree): a
  document that exceeds one (more than 256 levels of nesting, a text node
  over 10 MB, ...) is reported as the library's limit (is_library_limit),
  not as malformed XML.
"""
from __future__ import annotations

from typing import Any

# libxml2's XML_ERR_RESOURCE_LIMIT (lxml: etree.ErrorTypes.ERR_RESOURCE_LIMIT):
# a limit of the parser was reached, the document itself may be well-formed.
_ERR_RESOURCE_LIMIT = 114


def xml_reader() -> Any:
    """The lxml parser every XML reader in Crush uses."""
    from lxml import etree

    return etree.XMLParser(resolve_entities=False, no_network=True)


def is_library_limit(exc: BaseException) -> bool:
    """Whether *exc* (an lxml XMLSyntaxError) is libxml2 stopping at one of
    its limits rather than at something malformed in the document."""
    return getattr(exc, "code", None) == _ERR_RESOURCE_LIMIT


def declared_entities(root: Any) -> dict[str, str]:
    """Name -> replacement text of each entity the document's internal DTD
    subset declares. External DTDs are not read."""
    dtd = root.getroottree().docinfo.internalDTD
    if dtd is None:
        return {}
    return {
        str(entity.name): str(entity.content)
        for entity in dtd.iterentities()
        if entity.content is not None
    }
