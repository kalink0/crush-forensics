/// Writes the hive 2.2.3 fixtures with Hive's own writer.
///
/// Usage (from this folder): dart run bin/generate.dart <output dir>
///
/// Every box is written through the public Hive API (Hive.openBox, put,
/// delete, compact). Damaged files are made by changing the written file
/// afterwards; each such step is stated in the expected JSON under "damage"
/// and in the README.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:gen_hive_2_2_3/models.dart';
import 'package:hive/hive.dart';
// Type 16 is only written for DateTimeWithoutTZ values; the class is not
// exported by the package.
import 'package:hive/src/adapters/date_time_adapter.dart' show DateTimeWithoutTZ;
import 'package:hive_fixture_common/expected.dart';

const writer = 'hive 2.2.3 (hive_generator 2.0.1 adapters)';

/// Fixed AES key for the encrypted fixture: bytes 0x00..0x1F.
final aesKey = Uint8List.fromList(List.generate(32, (i) => i));

late ValueEncoder enc;

Map<String, Object?> _fields(List<(int, Object?)> fields) => {
      'fields': [
        for (final (index, value) in fields) [index, enc.encode(value)],
      ],
    };

Map<String, Object?>? customEncoder(Object v) {
  if (v is HiveList) {
    return {
      'type': 12,
      'box': v.box.name,
      'keys': [for (final o in v) encodeKey(o.key as Object)],
    };
  }
  if (v is List) return null;
  if (v is DateTimeWithoutTZ) {
    return {'type': 16, 'ms': v.millisecondsSinceEpoch.toString()};
  }
  if (v is DateTime) {
    return {
      'type': 18,
      'us': v.microsecondsSinceEpoch.toString(),
      'is_utc': v.isUtc,
      'encoding': 'ms',
    };
  }
  if (v is BigInt) return {'type': 17, 'v': v.toString()};
  if (v is Contact) {
    return {
      'type': 32,
      'declared': 0,
      'adapter': 'ContactAdapter (generated)',
      ..._fields([
        (0, v.name),
        (1, v.phone),
        (2, v.age),
        (3, v.lastSeen),
        (4, v.tags),
        (5, v.scores),
        (7, v.nickname),
      ]),
    };
  }
  if (v is Mood) {
    const bytes = {Mood.happy: 0, Mood.sad: 1, Mood.angry: 5};
    return {
      'type': 33,
      'declared': 1,
      'adapter': 'MoodAdapter (generated enum)',
      'enum_byte': bytes[v],
    };
  }
  if (v is EdgeLow) {
    return {
      'type': 255,
      'declared': 223,
      'adapter': 'EdgeLowAdapter (generated)',
      ..._fields([(0, v.v)]),
    };
  }
  if (v is RawBlob) {
    return {
      'type': 72,
      'declared': 40,
      'adapter': 'RawBlobAdapter (hand-written: uint32 LE counter + UTF-8 text without length)',
      'counter': v.counter,
      'text': v.text,
    };
  }
  if (v is Legacy) {
    return {
      'type': 82,
      'declared': 50,
      'adapter': 'IgnoredTypeAdapter (Hive.ignoreTypeId): type ID only, no payload',
    };
  }
  return null;
}

sealed class Op {}

class Put extends Op {
  Put(this.key, this.value);
  final Object key;
  final Object? value;
}

class Del extends Op {
  Del(this.key);
  final Object key;
}

late Directory work;
late Directory out;

Future<void> apply(Box<dynamic> box, List<Op> ops, [BoxLog? log]) async {
  for (final op in ops) {
    switch (op) {
      case Put(:final key, :final value):
        await box.put(key, value);
        log?.put(key, value);
      case Del(:final key):
        await box.delete(key);
        log?.delete(key);
    }
  }
}

Future<BoxLog> writeBox(
  String name,
  List<Op> ops, {
  HiveCipher? cipher,
  List<String> notes = const [],
}) async {
  final log = BoxLog('$name.hive', writer, enc, notes: notes);
  final box = await Hive.openBox<dynamic>(name, encryptionCipher: cipher);
  await apply(box, ops, log);
  await box.close();
  return log;
}

File boxFile(String name) => File('${work.path}/$name.hive');

void publish(String name, BoxLog log) {
  boxFile(name).copySync('${out.path}/$name.hive');
  log.writeJson(out);
}

List<int> frameOffsets(Uint8List bytes) {
  final offsets = <int>[];
  var pos = 0;
  while (pos + 4 <= bytes.length) {
    final len = ByteData.sublistView(bytes).getUint32(pos, Endian.little);
    if (len < 8 || pos + len > bytes.length) break;
    offsets.add(pos);
    pos += len;
  }
  return offsets;
}

String _hexKey() => aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Future<void> main(List<String> args) async {
  if (args.length != 1) {
    stderr.writeln('usage: dart run bin/generate.dart <output dir>');
    exit(2);
  }
  out = Directory(args[0])..createSync(recursive: true);
  work = Directory.systemTemp.createTempSync('hive_223_fixtures_');
  enc = ValueEncoder(Flavor.hive, customEncoder);

  Hive
    ..init(work.path)
    ..registerAdapter(ContactAdapter())
    ..registerAdapter(MoodAdapter())
    ..registerAdapter(EdgeLowAdapter())
    ..registerAdapter(RawBlobAdapter())
    ..ignoreTypeId<Legacy>(50);

  // 1. Every value type Hive 2.2.3 writes.
  publish(
    'h223_types',
    await writeBox('h223_types', [
      Put('null', null),
      Put('int_zero', 0),
      Put('int_pos', 42),
      Put('int_neg', -7),
      Put('double', 3.5),
      Put('bool_true', true),
      Put('bool_false', false),
      Put('string', 'hello'),
      Put('string_empty', ''),
      Put('string_unicode', 'Grüße 👋 中文'),
      Put('bytes', Uint8List.fromList([0, 1, 2, 0x7F, 0x80, 0xFF])),
      Put('bytes_empty', Uint8List(0)),
      Put('int_list', <int>[1, -2, 3]),
      Put('double_list', <double>[1.5, -0.25]),
      Put('bool_list', <bool>[true, false, true]),
      Put('string_list', <String>['a', '', 'ü']),
      Put('dynamic_list', <dynamic>[1, 'two', 3.0, true]),
      Put('list_containing_null', <dynamic>[1, null, 3]),
      Put('map', <String, dynamic>{'a': 1, 'b': 'x'}),
      Put('map_int_keys', <int, String>{1: 'one', 2: 'two'}),
      Put('datetime_legacy', DateTimeWithoutTZ.fromMillisecondsSinceEpoch(1700000000123)),
      Put('datetime_utc', DateTime.utc(2024, 2, 29, 13, 45, 30, 123)),
      Put('datetime_local', DateTime.fromMillisecondsSinceEpoch(1700000000123)),
      Put('datetime_utc_sub_ms', DateTime.utc(2024, 2, 29, 13, 45, 30, 123, 456)),
      Put('datetime_pre_epoch', DateTime.utc(1950, 6, 15, 8, 30, 0, 250)),
      Put('bigint_pos', BigInt.parse('123456789012345678901234567890')),
      Put('bigint_neg', BigInt.from(-42)),
    ], notes: [
      'Hive 2.2.3 stores DateTime (type 18) as whole milliseconds; datetime_utc_sub_ms loses its 456 µs.',
    ]),
  );

  // 2. Doubles and ints at the edges of float64.
  publish(
    'h223_doubles',
    await writeBox('h223_doubles', [
      Put('nan', double.nan),
      Put('inf', double.infinity),
      Put('neg_inf', double.negativeInfinity),
      Put('neg_zero', -0.0),
      Put('min_subnormal', 5e-324),
      Put('max_finite', double.maxFinite),
      Put('int_2p53_plus_1', 9007199254740993),
      Put('int_max', 9223372036854775807),
    ]),
  );

  // 3. Keys.
  {
    final log = BoxLog('h223_keys.hive', writer, enc);
    final box = await Hive.openBox<dynamic>('h223_keys');
    final k0 = await box.add('auto 0');
    log.put(k0, 'auto 0');
    await apply(box, [
      Put(7, 'int key 7'),
      Put('7', 'string key "7"'),
      Put(4294967295, 'largest int key'),
      Put('', 'empty key'),
      Put('a' * 255, '255 ASCII bytes'),
      Put('€' * 85, '255 UTF-8 bytes from 85 x U+20AC'),
      Put('🔑', 'emoji key'),
      Put('empty_value', ''),
    ], log);
    await box.close();
    publish('h223_keys', log);
  }

  // 4. Overlong UTF-8 key (length byte = UTF-8 length modulo 256).
  publish(
    'h223_key_overlong',
    await writeBox('h223_key_overlong', [
      Put('before', 1),
      Put('ü' * 200, 'value after an overlong key'),
      Put('after', 2),
    ], notes: [
      'Key 2 is 200 x U+00FC = 400 UTF-8 bytes; the length byte holds 400 & 0xFF = 144.',
    ]),
  );

  // 5. Overwritten and deleted keys, and the same history compacted.
  List<Op> historyOps() => [
        Put('a', 1),
        Put('b', 2),
        Put('a', 3),
        Del('b'),
        Put('c', 4),
        Del('c'),
        Put('c', 5),
        Put(10, 'int key'),
        Del(10),
        Put('d', 'last'),
      ];
  publish('h223_overwrite_delete', await writeBox('h223_overwrite_delete', historyOps()));
  {
    final box = await Hive.openBox<dynamic>('h223_compacted');
    await apply(box, historyOps());
    await box.compact();
    await box.close();
    final log = BoxLog('h223_compacted.hive', writer, enc, notes: [
      'Written with the ops of h223_overwrite_delete, then box.compact().',
    ])
      ..put('a', 3)
      ..put('c', 5)
      ..put('d', 'last');
    publish('h223_compacted', log);
  }

  // 6. Encrypted box.
  {
    final alice = Contact('Eve', null, 33, DateTime.utc(2023, 5, 6), ['x'], {'s': 1.0}, null);
    final log = await writeBox('h223_encrypted', [
      Put('string', 'secret text'),
      Put('int', 12345),
      Put('contact', alice),
      Put('string', 'overwritten secret'),
      Del('int'),
    ], cipher: HiveAesCipher(aesKey), notes: [
      'AES key = bytes 00..1f. IVs are random per frame (Hive draws them).',
    ]);
    log.extra['aes_key_hex'] = _hexKey();
    log.extra['crc_seed'] = 'key';
    publish('h223_encrypted', log);
  }

  // 7. Damaged tail.
  {
    final log = await writeBox('h223_damaged_tail', [
      Put('one', 1),
      Put('two', 'zwei'),
      Put('three', 'the frame that gets cut'),
    ]);
    final bytes = boxFile('h223_damaged_tail').readAsBytesSync();
    final offs = frameOffsets(bytes);
    final cut = bytes.length - 7;
    File('${out.path}/h223_damaged_tail.hive').writeAsBytesSync(bytes.sublist(0, cut));
    log.extra['damage'] = {
      'kind': 'truncated',
      'file_size': cut,
      'incomplete_frame_index': offs.length - 1,
      'incomplete_frame_offset': offs.last,
    };
    log.writeJson(out);
  }

  // 8. Nested values.
  publish(
    'h223_nested',
    await writeBox('h223_nested', [
      Put('deep', <String, dynamic>{
        'level1': <dynamic>[
          1,
          <String, dynamic>{'level2': <dynamic>[true, null, <int>[7, 8]]},
        ],
      }),
      Put('map_repeated_keys', Map<dynamic, dynamic>.identity()
        ..[1] = 'int key 1'
        ..[1.0] = 'double key 1.0'),
    ], notes: [
      'map_repeated_keys is an identity map: Hive stores both entries; reading it back keeps key 1 with value "double key 1.0".',
    ]),
  );

  // 9. Custom objects.
  final alice = Contact('Alice', '+49 30 123456', 34,
      DateTime.utc(2024, 3, 1, 12), ['friend', 'work'], {'trust': 0.9}, 'Al');
  publish(
    'h223_custom',
    await writeBox('h223_custom', [
      Put('contact', alice),
      Put('contact_nulls', Contact('Bob', null, 0, DateTime.utc(1999), [], {}, null)),
      Put('mood_happy', Mood.happy),
      Put('mood_angry', Mood.angry),
      Put('moods', <Mood>[Mood.sad, Mood.angry]),
      Put('edge_low', EdgeLow(-1)),
      Put('raw_blob', RawBlob(7, 'payload without length')),
      Put('legacy', const Legacy()),
    ]),
  );

  // 10. HiveList.
  {
    final contacts = await Hive.openBox<Contact>('h223_hivelist_contacts');
    final clog = BoxLog('h223_hivelist_contacts.hive', writer, enc);
    final a = Contact('Ann', null, 20, DateTime.utc(2020), [], {}, null);
    final b = Contact('Ben', '555', 30, DateTime.utc(2021), ['x'], {}, null);
    await contacts.put('ann', a);
    clog.put('ann', a);
    final bKey = await contacts.add(b);
    clog.put(bKey, b);
    final lists = await Hive.openBox<dynamic>('h223_hivelist');
    final llog = BoxLog('h223_hivelist.hive', writer, enc);
    final full = HiveList<Contact>(contacts, objects: [a, b]);
    await lists.put('members', full);
    llog.put('members', full);
    await lists.close();
    await contacts.close();
    publish('h223_hivelist_contacts', clog);
    publish('h223_hivelist', llog);
  }

  await Hive.close();
  work.deleteSync(recursive: true);
  stdout.writeln('fixtures written to ${out.path}');
  exit(exitCode);
}
