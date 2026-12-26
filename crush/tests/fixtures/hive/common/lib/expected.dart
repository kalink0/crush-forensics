/// Expected-value log for the Hive fixture generators.
///
/// Every generator records each `put`/`delete` it hands to Hive, in the order
/// Hive appends the frames, together with the value it passed in. The JSON
/// written from that log is what the Crush tests compare the reader against,
/// so expected values come from the generator's input, never from a reader.
///
/// Value encoding (`"type"` is the Hive type ID the writer selects for the
/// value; the dispatch below follows `BinaryWriterImpl.write` of the library
/// named by [Flavor]):
///
/// - 0 null: `{}`
/// - 1 int: `{"input": "<decimal>"}` (stored as `input.toDouble()`)
/// - 2 double: `{"f64": "<16 hex digits, IEEE-754 bits>"}`
/// - 3 bool: `{"v": true}`
/// - 4 String: `{"v": "..."}`
/// - 5 Uint8List: `{"hex": "..."}` or, above 4096 bytes,
///   `{"len": n, "pattern": "byte[i] = i & 0xFF"}` (see [patternBytes])
/// - 6 / 13 int list / set: `{"items": ["<decimal>", ...]}`
/// - 7 / 14 double list / set: `{"items": ["<f64 hex>", ...]}`
/// - 8 bool list: `{"items": [true, ...]}`
/// - 9 / 15 String list / set: `{"items": ["...", ...]}`
/// - 10 / 19 dynamic list / set: `{"items": [<value>, ...]}`
/// - 11 Map: `{"entries": [[<key value>, <value>], ...]}` in write order
/// - 12 HiveList: `{"box": "...", "keys": [<key>, ...]}`
/// - 16 DateTime without zone: `{"ms": "<millisecondsSinceEpoch>"}`
/// - 17 BigInt: `{"v": "<decimal>"}`
/// - 18 DateTime: `{"us": "<microsecondsSinceEpoch>", "is_utc": bool,
///   "encoding": "ms" | "ms_fraction"}`
/// - 20 Duration: `{"us": "<inMicroseconds>", "encoding": "ms" | "ms_fraction"}`
/// - custom IDs: whatever the generator's [CustomEncoder] returns, always
///   with `"declared"` (the ID the app declared) and `"adapter"`.
///
/// Keys: `{"t": "int", "v": n}` or `{"t": "str", "v": "...", "utf8_len": n}`.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Which writer's dispatch order applies.
enum Flavor {
  /// isar/hive 2.2.3: a list containing null is a dynamic list; no sets.
  hive,

  /// hive_ce: sets, Duration, extended type IDs.
  hiveCe,
}

/// Returns the expected encoding for values the generic dispatch can't
/// classify (DateTime, BigInt, Duration, HiveList, custom objects), or null.
typedef CustomEncoder = Map<String, Object?>? Function(Object value);

/// IEEE-754 bits of [v] as 16 hex digits (big-endian digit order).
String f64Hex(double v) {
  // Two 32-bit halves: Dart ints are signed 64-bit, so getUint64 of a value
  // with the sign bit set doesn't print as unsigned hex.
  final b = ByteData(8)..setFloat64(0, v);
  return b.getUint32(0).toRadixString(16).padLeft(8, '0') +
      b.getUint32(4).toRadixString(16).padLeft(8, '0');
}

/// Byte list of [length] bytes with byte i = i & 0xFF.
Uint8List patternBytes(int length) =>
    Uint8List.fromList([for (var i = 0; i < length; i++) i & 0xFF]);

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// Expected encoding of a frame key.
Map<String, Object?> encodeKey(Object key) {
  if (key is String) {
    return {'t': 'str', 'v': key, 'utf8_len': utf8.encode(key).length};
  }
  return {'t': 'int', 'v': key as int};
}

/// Encodes values in the order `BinaryWriterImpl.write` checks them.
class ValueEncoder {
  ValueEncoder(this.flavor, this.custom);

  final Flavor flavor;
  final CustomEncoder custom;

  Map<String, Object?> encode(Object? value) {
    if (value == null) return {'type': 0};
    if (value is int) return {'type': 1, 'input': value.toString()};
    if (value is double) return {'type': 2, 'f64': f64Hex(value)};
    if (value is bool) return {'type': 3, 'v': value};
    if (value is String) return {'type': 4, 'v': value};
    if (value is List) return _list(value);
    if (flavor == Flavor.hiveCe && value is Set) return _set(value);
    if (value is Map) {
      return {
        'type': 11,
        'entries': [
          for (final e in value.entries) [encode(e.key), encode(e.value)],
        ],
      };
    }
    final c = custom(value);
    if (c == null) {
      throw ArgumentError('no expected encoding for ${value.runtimeType}');
    }
    return c;
  }

  Map<String, Object?> _list(List value) {
    // HiveList is classified by the custom encoder (it needs the box name).
    final c = custom(value);
    if (c != null) return c;
    if (flavor == Flavor.hive && value.contains(null)) {
      return {'type': 10, 'items': [for (final v in value) encode(v)]};
    }
    if (value is Uint8List) {
      if (value.length > 4096) {
        // Large byte lists are always built by [patternBytes].
        for (var i = 0; i < value.length; i++) {
          if (value[i] != (i & 0xFF)) {
            throw ArgumentError('large Uint8List must come from patternBytes');
          }
        }
        return {'type': 5, 'len': value.length, 'pattern': 'byte[i] = i & 0xFF'};
      }
      return {'type': 5, 'hex': _hex(value)};
    }
    if (value is List<int>) {
      return {'type': 6, 'items': [for (final v in value) v.toString()]};
    }
    if (value is List<double>) {
      return {'type': 7, 'items': [for (final v in value) f64Hex(v)]};
    }
    if (value is List<bool>) return {'type': 8, 'items': value};
    if (value is List<String>) return {'type': 9, 'items': value};
    return {'type': 10, 'items': [for (final v in value) encode(v)]};
  }

  Map<String, Object?> _set(Set value) {
    if (value is Set<int>) {
      return {'type': 13, 'items': [for (final v in value) v.toString()]};
    }
    if (value is Set<double>) {
      return {'type': 14, 'items': [for (final v in value) f64Hex(v)]};
    }
    if (value is Set<String>) return {'type': 15, 'items': value.toList()};
    return {'type': 19, 'items': [for (final v in value) encode(v)]};
  }
}

/// One frame as the generator handed it to Hive.
class _Op {
  _Op(this.key, this.value, {required this.deleted});
  final Object key;
  final Map<String, Object?>? value;
  final bool deleted;
}

/// Frame log of one box file.
class BoxLog {
  BoxLog(this.file, this.writer, this.encoder, {this.notes = const []});

  final String file;
  final String writer;
  final ValueEncoder encoder;
  final List<String> notes;
  final Map<String, Object?> extra = {};
  final List<_Op> _ops = [];

  void put(Object key, Object? value) =>
      _ops.add(_Op(key, encoder.encode(value), deleted: false));

  void delete(Object key) => _ops.add(_Op(key, null, deleted: true));

  /// State of every frame in file order: a frame with a later frame for the
  /// same key is Overwritten, the last frame of a key is Live or, for a
  /// deletion frame, Deleted.
  List<Map<String, Object?>> frames() {
    final lastIndex = <Object, int>{};
    for (var i = 0; i < _ops.length; i++) {
      lastIndex[_ops[i].key] = i;
    }
    return [
      for (var i = 0; i < _ops.length; i++)
        {
          'index': i,
          'key': encodeKey(_ops[i].key),
          'deleted': _ops[i].deleted,
          if (!_ops[i].deleted) 'value': _ops[i].value,
          'state': lastIndex[_ops[i].key] != i
              ? 'Overwritten'
              : (_ops[i].deleted ? 'Deleted' : 'Live'),
        },
    ];
  }

  void writeJson(Directory outDir) {
    final json = {
      'file': file,
      'writer': writer,
      if (notes.isNotEmpty) 'notes': notes,
      ...extra,
      'frames': frames(),
    };
    final out = File('${outDir.path}/${_stem(file)}.expected.json');
    out.writeAsStringSync('${const JsonEncoder.withIndent('  ').convert(json)}\n');
  }

  static String _stem(String name) {
    for (final ext in ['.hive.gz', '.hivec', '.hive']) {
      if (name.endsWith(ext)) return name.substring(0, name.length - ext.length);
    }
    return name;
  }
}
