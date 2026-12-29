# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 - now Marco Neumann (kalink0)
"""Registers all built-in parsers in priority order.

Specific parsers go first. HexFallbackParser must always be last —
it matches everything and acts as a catch-all.
"""
from crush.core.registry import ParserRegistry
from crush.parsers.sqlite_parser import SQLiteParser
from crush.parsers.sqlite_journal_parser import SQLiteJournalParser
from crush.parsers.sqlite_wal_parser import SQLiteWALParser
from crush.parsers.xml_parser import XmlParser
from crush.parsers.plist_parser import PlistParser
from crush.parsers.abx_parser import AbxParser
from crush.parsers.segb_parser import SegbParser
from crush.parsers.leveldb_parser import LeveldbParser
from crush.parsers.chromium_cache_parser import ChromiumCacheParser
from crush.parsers.realm_parser import RealmParser
from crush.parsers.image_parser import ImageParser
from crush.parsers.media_parser import MediaParser
from crush.parsers.json_parser import JsonParser
from crush.parsers.pdf_parser import PDFParser
from crush.parsers.hex_fallback import HexFallbackParser
from crush.parsers.log_parser import LogParser  # noqa: F401 — explicit-only, not auto-registered
from crush.parsers.protobuf_parser import ProtobufParser
from crush.parsers.flatbuffers_parser import FlatBuffersParser
from crush.parsers.mmkv_parser import MMKVParser
from crush.parsers.coredata_omo_parser import CoreDataOmoParser
from crush.parsers.ese_parser import EseParser
from crush.parsers.hive_parser import HiveParser

__all__ = ["ParserRegistry"]

# By content only and before the parsers that also go by extension: a PDF
# named .jpg opens as a PDF.
ParserRegistry.register(PDFParser())
ParserRegistry.register(SQLiteParser())
ParserRegistry.register(SQLiteJournalParser())
ParserRegistry.register(SQLiteWALParser())
ParserRegistry.register(XmlParser())
ParserRegistry.register(PlistParser())
ParserRegistry.register(AbxParser())
ParserRegistry.register(SegbParser())
ParserRegistry.register(LeveldbParser())
ParserRegistry.register(ChromiumCacheParser())
ParserRegistry.register(RealmParser())
ParserRegistry.register(ImageParser())
ParserRegistry.register(MediaParser())
ParserRegistry.register(JsonParser())
ParserRegistry.register(CoreDataOmoParser())
ParserRegistry.register(EseParser())
ParserRegistry.register(HiveParser())  # by the first frame (can_parse_node), no magic bytes
ParserRegistry.register(ProtobufParser())  # explicit-only (can_parse=False), registered for DISPLAY_NAME lookup
ParserRegistry.register(FlatBuffersParser())  # explicit-only (no reliable magic), as Protobuf
ParserRegistry.register(MMKVParser())  # explicit-only (can_parse=False, no magic bytes to detect)
ParserRegistry.register(HexFallbackParser())  # Must be last
