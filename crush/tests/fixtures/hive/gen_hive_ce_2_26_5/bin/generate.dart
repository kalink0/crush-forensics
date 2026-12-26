/// Writes the hive_ce 2.26.5 fixtures with Hive CE's own writer.
///
/// Usage (from this folder): dart run bin/generate.dart <output dir>
///
/// Every box is written through the public Hive CE API (Hive.openBox,
/// put, delete, compact, IsolatedHive, LazyBox). Damaged files are made by
/// changing the written file afterwards; each such step is stated in the
/// expected JSON under "damage" and in the README.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:gen_hive_ce_2_26_5/models.dart';
import 'package:hive_ce/hive_ce.dart';
// Type 16 is only written for DateTimeWithoutTZ values; the class is not
// exported by the package.
import 'package:hive_ce/src/adapters/date_time_adapter.dart'
    show DateTimeWithoutTZ;
import 'package:hive_fixture_common/expected.dart';

const writer = 'hive_ce 2.26.5 (hive_ce_generator 1.13.1 adapters)';

/// Fixed AES key for the encrypted fixtures: bytes 0x00..0x1F.
final aesKey = Uint8List.fromList(List.generate(32, (i) => i));

Map<String, Object?> _fields(ValueEncoder enc, List<(int, Object?)> fields) => {
      'fields': [
        for (final (index, value) in fields) [index, enc.encode(value)],
      ],
    };

late ValueEncoder enc;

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
      'encoding': 'ms_fraction',
    };
  }
  if (v is BigInt) return {'type': 17, 'v': v.toString()};
  if (v is Duration) {
    return {
      'type': 20,
      'us': v.inMicroseconds.toString(),
      'encoding': 'ms_fraction',
    };
  }
  if (v is Contact) {
    return {
      'type': 32,
      'declared': 0,
      'adapter': 'ContactAdapter (generated)',
      ..._fields(enc, [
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
      ..._fields(enc, [(0, v.v)]),
    };
  }
  if (v is EdgeExt) {
    return {
      'type': 320,
      'declared': 224,
      'adapter': 'EdgeExtAdapter (generated)',
      ..._fields(enc, [(0, v.label), (1, v.flag)]),
    };
  }
  if (v is Note) {
    return {
      'type': 1096,
      'declared': 1000,
      'adapter': 'NoteAdapter (generated)',
      ..._fields(enc, [(0, v.text), (1, v.author), (2, v.moods), (3, v.extra)]),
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

/// A put or delete handed to Hive in order.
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

Future<BoxLog> writeBox(
  String name,
  List<Op> ops, {
  HiveCipher? cipher,
  List<String> notes = const [],
}) async {
  final log = BoxLog('$name.hive', writer, enc, notes: notes);
  final box = await Hive.openBox<dynamic>(name, encryptionCipher: cipher);
  for (final op in ops) {
    switch (op) {
      case Put(:final key, :final value):
        await box.put(key, value);
        log.put(key, value);
      case Del(:final key):
        await box.delete(key);
        log.delete(key);
    }
  }
  await box.close();
  return log;
}

File boxFile(String name) => File('${work.path}/$name.hive');

void publish(String name, BoxLog log, {String? asName}) {
  final target = asName ?? '$name.hive';
  boxFile(name).copySync('${out.path}/$target');
  log.writeJson(out);
}

/// File offsets of the frames in a box file, by walking the frame lengths.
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

List<Op> typeOps() => [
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
      Put('int_list_empty', <int>[]),
      Put('double_list', <double>[1.5, -0.25]),
      Put('bool_list', <bool>[true, false, true]),
      Put('string_list', <String>['a', '', 'ü']),
      Put('dynamic_list', <dynamic>[1, 'two', 3.0, null, true]),
      Put('nullable_int_list', <int?>[1, null, 3]),
      Put('map', <String, dynamic>{'a': 1, 'b': 'x'}),
      Put('map_int_keys', <int, String>{1: 'one', 2: 'two'}),
      Put('map_empty', <dynamic, dynamic>{}),
      Put('int_set', <int>{3, 1, 2}),
      Put('double_set', <double>{0.5, 1.5}),
      Put('string_set', <String>{'x', 'y'}),
      Put('dynamic_set', <dynamic>{1, 'a', null}),
      Put('datetime_legacy', DateTimeWithoutTZ.fromMillisecondsSinceEpoch(1700000000123)),
      Put('datetime_utc', DateTime.utc(2024, 2, 29, 13, 45, 30, 123, 456)),
      Put('datetime_local', DateTime.fromMicrosecondsSinceEpoch(1700000000123456)),
      Put('datetime_utc_whole_ms', DateTime.utc(2001, 9, 9, 1, 46, 40)),
      Put('datetime_pre_epoch', DateTime.utc(1950, 6, 15, 8, 30, 0, 250, 750)),
      Put('bigint_pos', BigInt.parse('123456789012345678901234567890')),
      Put('bigint_neg', BigInt.from(-42)),
      Put('bigint_zero', BigInt.zero),
      Put('duration', const Duration(days: 1, hours: 2, minutes: 3, seconds: 4, milliseconds: 5, microseconds: 6)),
      Put('duration_neg', const Duration(milliseconds: -1500, microseconds: -250)),
      Put('duration_zero', Duration.zero),
    ];

Future<void> main(List<String> args) async {
  if (args.length != 1) {
    stderr.writeln('usage: dart run bin/generate.dart <output dir>');
    exit(2);
  }
  out = Directory(args[0])..createSync(recursive: true);
  work = Directory.systemTemp.createTempSync('hive_ce_fixtures_');
  enc = ValueEncoder(Flavor.hiveCe, customEncoder);

  Hive
    ..init(work.path)
    ..registerAdapter(ContactAdapter())
    ..registerAdapter(MoodAdapter())
    ..registerAdapter(EdgeLowAdapter())
    ..registerAdapter(EdgeExtAdapter())
    ..registerAdapter(NoteAdapter())
    ..registerAdapter(RawBlobAdapter())
    ..ignoreTypeId<Legacy>(50);

  // 1. Every built-in value type.
  publish('ce_types', await writeBox('ce_types', typeOps()));

  // 2. Doubles and ints at the edges of float64.
  publish(
    'ce_doubles',
    await writeBox('ce_doubles', [
      Put('nan', double.nan),
      Put('inf', double.infinity),
      Put('neg_inf', double.negativeInfinity),
      Put('neg_zero', -0.0),
      Put('min_subnormal', 5e-324),
      Put('max_finite', double.maxFinite),
      Put('int_2p53', 9007199254740992),
      Put('int_2p53_plus_1', 9007199254740993),
      Put('int_neg_2p53', -9007199254740992),
      Put('int_max', 9223372036854775807),
      Put('int_min', -9223372036854775808),
      Put('double_list_special', <double>[double.nan, double.infinity, -0.0]),
    ], notes: [
      'Ints are stored as input.toDouble(); 2^53+1, int_max and int_min are not exactly representable.',
    ]),
  );

  // 3. Keys: int keys incl. auto-increment and 0xFFFFFFFF, string keys at
  //    the 255-byte limit, Unicode, empty key, empty values.
  {
    final log = BoxLog('ce_keys.hive', writer, enc);
    final box = await Hive.openBox<dynamic>('ce_keys');
    final k0 = await box.add('auto 0');
    log.put(k0, 'auto 0');
    final k1 = await box.add('auto 1');
    log.put(k1, 'auto 1');
    for (final op in <Op>[
      Put(7, 'int key 7'),
      Put('7', 'string key "7"'),
      Put(4294967295, 'largest int key'),
      Put('', 'empty key'),
      Put('a' * 255, '255 ASCII bytes'),
      Put('€' * 85, '255 UTF-8 bytes from 85 x U+20AC'),
      Put('ключ', 'Cyrillic key'),
      Put('🔑', 'emoji key'),
      Put('empty_value', ''),
    ]) {
      final p = op as Put;
      await box.put(p.key, p.value);
      log.put(p.key, p.value);
    }
    await box.close();
    publish('ce_keys', log);
  }

  // 4. A string key whose UTF-8 form exceeds 255 bytes. Hive checks the
  //    UTF-16 length only (in an assert, off in release builds) and writes
  //    the UTF-8 length modulo 256 into the key length byte.
  publish(
    'ce_key_overlong',
    await writeBox('ce_key_overlong', [
      Put('before', 1),
      Put('ü' * 200, 'value after an overlong key'),
      Put('after', 2),
    ], notes: [
      'Key 2 is 200 x U+00FC = 400 UTF-8 bytes; the length byte holds 400 & 0xFF = 144.',
    ]),
  );

  // 5. Overwritten and deleted keys.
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
  publish('ce_overwrite_delete', await writeBox('ce_overwrite_delete', historyOps()));

  // 6. The same history, compacted by Hive (box.compact()).
  {
    final log = BoxLog('ce_compacted.hive', writer, enc, notes: [
      'Written with the ops of ce_overwrite_delete, then box.compact(): only live frames remain, in their original order.',
    ]);
    final box = await Hive.openBox<dynamic>('ce_compacted');
    for (final op in historyOps()) {
      switch (op) {
        case Put(:final key, :final value):
          await box.put(key, value);
        case Del(:final key):
          await box.delete(key);
      }
    }
    await box.compact();
    await box.close();
    log
      ..put('a', 3)
      ..put('c', 5)
      ..put('d', 'last');
    publish('ce_compacted', log);

    // A compaction interrupted by a crash leaves <name>.hivec with the
    // frames copied so far. Simulated by cutting the compacted file inside
    // its last frame.
    final bytes = boxFile('ce_compacted').readAsBytesSync();
    final offs = frameOffsets(bytes);
    final cut = offs.last + 5;
    File('${out.path}/ce_compaction_interrupted.hivec')
        .writeAsBytesSync(bytes.sublist(0, cut));
    final hivec = BoxLog('ce_compaction_interrupted.hivec', writer, enc, notes: [
      'Copy of ce_compacted.hive cut 5 bytes into its last frame, as left by a crash during compaction.',
    ]);
    hivec
      ..put('a', 3)
      ..put('c', 5)
      ..put('d', 'last');
    hivec.extra['damage'] = {
      'kind': 'truncated',
      'file_size': cut,
      'incomplete_frame_index': offs.length - 1,
      'incomplete_frame_offset': offs.last,
    };
    hivec.writeJson(out);
  }

  // 7. Encrypted box (fixed key, random IV per frame from Hive).
  {
    final ops = <Op>[
      Put('string', 'secret text'),
      Put('int', 12345),
      Put('list', <dynamic>[1, 'x', null]),
      Put('datetime', DateTime.utc(2024, 1, 2, 3, 4, 5, 6, 7)),
      Put('contact', Contact('Eve', null, 33, DateTime.utc(2023, 5, 6), ['x'], {'s': 1.0}, null)),
      Put('string', 'overwritten secret'),
      Del('int'),
      Put(5, 'int key'),
    ];
    final log = await writeBox('ce_encrypted', ops, cipher: HiveAesCipher(aesKey), notes: [
      'AES key = bytes 00..1f (hex 000102...1f). IVs are random per frame (Hive draws them).',
    ]);
    log.extra['aes_key_hex'] = aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    log.extra['crc_seed'] = 'key';
    publish('ce_encrypted', log);
  }

  // 8. Damaged tail: the file cut inside its last frame (crash mid-write).
  {
    final log = await writeBox('ce_damaged_tail', [
      Put('one', 1),
      Put('two', 'zwei'),
      Put('three', <int>[3, 3, 3]),
      Put('four', 'the frame that gets cut'),
    ]);
    final bytes = boxFile('ce_damaged_tail').readAsBytesSync();
    final offs = frameOffsets(bytes);
    final cut = bytes.length - 7;
    File('${out.path}/ce_damaged_tail.hive').writeAsBytesSync(bytes.sublist(0, cut));
    log.extra['damage'] = {
      'kind': 'truncated',
      'file_size': cut,
      'incomplete_frame_index': offs.length - 1,
      'incomplete_frame_offset': offs.last,
    };
    log.writeJson(out);
  }

  // 8b. Encrypted box with a damaged tail (crash mid-write).
  {
    final log = await writeBox('ce_encrypted_damaged_tail', [
      Put('token', 'secret one'),
      Put('count', 3),
      Put('token', 'secret two'),
      Del('count'),
      Put('last', 'the frame that gets cut'),
    ], cipher: HiveAesCipher(aesKey), notes: [
      'AES key = bytes 00..1f. IVs are random per frame (Hive draws them).',
    ]);
    final bytes = boxFile('ce_encrypted_damaged_tail').readAsBytesSync();
    final offs = frameOffsets(bytes);
    final cut = bytes.length - 7;
    File('${out.path}/ce_encrypted_damaged_tail.hive').writeAsBytesSync(bytes.sublist(0, cut));
    log.extra['aes_key_hex'] = aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    log.extra['crc_seed'] = 'key';
    log.extra['damage'] = {
      'kind': 'truncated',
      'file_size': cut,
      'incomplete_frame_index': offs.length - 1,
      'incomplete_frame_offset': offs.last,
    };
    log.writeJson(out);
  }

  // 8c. A box Hive opened and closed without writing: Hive creates the file
  //     on openBox, so it stays empty (0 B).
  publish('ce_empty', await writeBox('ce_empty', [], notes: [
    'Opened and closed by Hive without a write: 0 B.',
  ]));

  // 9. CRC mismatch in the middle with valid frames after it.
  {
    final log = await writeBox('ce_crc_mid', [
      Put('k1', 'first'),
      Put('k2', 'second'),
      Put('k3', 'third, damaged'),
      Put('k4', 'fourth'),
      Put('k2', 'second, overwritten after the damage'),
      Put('k5', 5),
    ]);
    final bytes = boxFile('ce_crc_mid').readAsBytesSync();
    final offs = frameOffsets(bytes);
    // Flip one bit in the last value byte before the CRC of frame index 2.
    final flipAt = offs[3] - 5;
    bytes[flipAt] ^= 0x01;
    File('${out.path}/ce_crc_mid.hive').writeAsBytesSync(bytes);
    log.extra['damage'] = {
      'kind': 'bit_flipped',
      'frame_index': 2,
      'frame_offset': offs[2],
      'byte_offset': flipAt,
      'frames_after': offs.length - 3,
    };
    log.writeJson(out);
  }

  // 10. One frame larger than 1 MiB (gzip-compressed fixture).
  {
    final log = await writeBox('ce_large_frame', [
      Put('before', 'small'),
      Put('big', patternBytes(1536 * 1024)),
      Put('after', 'small again'),
    ]);
    final gz = gzip.encode(boxFile('ce_large_frame').readAsBytesSync());
    File('${out.path}/ce_large_frame.hive.gz').writeAsBytesSync(gz);
    log.writeJson(out);
  }

  // 11. Nested values and a map whose stored keys repeat.
  {
    final identity = Map<dynamic, dynamic>.identity()
      ..[1] = 'int key 1'
      ..[1.0] = 'double key 1.0'
      ..[String.fromCharCodes('dup'.codeUnits)] = 'first "dup"'
      ..[String.fromCharCodes('dup'.codeUnits)] = 'second "dup"';
    publish(
      'ce_nested',
      await writeBox('ce_nested', [
        Put('deep', <String, dynamic>{
          'level1': <String, dynamic>{
            'level2': <dynamic>[
              1,
              <String, dynamic>{
                'level3': <dynamic>[true, null, <int>[7, 8]],
              },
            ],
          },
        }),
        Put('list_of_maps', <dynamic>[
          <String, dynamic>{'id': 1},
          <String, dynamic>{'id': 2, 'tags': <String>['a']},
        ]),
        Put('map_with_list_keys', <dynamic, dynamic>{
          <int>[1]: 'first list',
          <int>[1]: 'second equal list',
        }),
        Put('map_repeated_keys', identity),
      ], notes: [
        'map_repeated_keys is an identity map: Hive stores all four entries; Dart reading it back keeps the first key object and the last value for keys that are == (1 == 1.0, the two "dup" strings).',
        'map_with_list_keys: lists compare by identity in Dart, so both entries survive a read.',
      ]),
    );
  }

  // 12. Custom objects through generated and hand-written adapters.
  final alice = Contact('Alice', '+49 30 123456', 34,
      DateTime.utc(2024, 3, 1, 12), ['friend', 'work'], {'trust': 0.9}, 'Al');
  publish(
    'ce_custom',
    await writeBox('ce_custom', [
      Put('contact', alice),
      Put('contact_nulls', Contact('Bob', null, 0, DateTime.utc(1999), [], {}, null)),
      Put('mood_happy', Mood.happy),
      Put('mood_angry', Mood.angry),
      Put('edge_low', EdgeLow(-1)),
      Put('edge_ext', EdgeExt('extended id', true)),
      Put('note', Note('nested custom objects', alice, [Mood.sad, Mood.angry], EdgeExt('inner', false))),
      Put('raw_blob', RawBlob(7, 'payload without length')),
      Put('legacy', const Legacy()),
    ]),
  );

  // 13. HiveList: objects of one box referenced from another.
  {
    final contacts = await Hive.openBox<Contact>('ce_hivelist_contacts');
    final clog = BoxLog('ce_hivelist_contacts.hive', writer, enc);
    final a = Contact('Ann', null, 20, DateTime.utc(2020), [], {}, null);
    final b = Contact('Ben', '555', 30, DateTime.utc(2021), ['x'], {}, null);
    final c = Contact('Cid', null, 40, DateTime.utc(2022), [], {}, null);
    await contacts.put('ann', a);
    clog.put('ann', a);
    await contacts.put('ben', b);
    clog.put('ben', b);
    final cKey = await contacts.add(c);
    clog.put(cKey, c);

    final lists = await Hive.openBox<dynamic>('ce_hivelist');
    final llog = BoxLog('ce_hivelist.hive', writer, enc);
    final full = HiveList<Contact>(contacts, objects: [a, b, c]);
    final empty = HiveList<Contact>(contacts);
    await lists.put('members', full);
    llog.put('members', full);
    await lists.put('nobody', empty);
    llog.put('nobody', empty);
    await lists.close();
    await contacts.close();
    publish('ce_hivelist_contacts', clog);
    publish('ce_hivelist', llog);
  }

  // 14. A box whose first frame holds a Duration.
  publish(
    'ce_first_duration',
    await writeBox('ce_first_duration', [
      Put('elapsed', const Duration(seconds: 90, microseconds: 1)),
      Put('label', 'after the duration'),
    ]),
  );

  // 15. Lazy box and IsolatedHive: same ops as a normal box, compared byte
  //     for byte. Only published when they differ.
  {
    final ops = <Op>[
      Put('s', 'text'),
      Put('i', 1),
      Put('l', <dynamic>[1, 'a']),
      Put('s', 'again'),
      Del('i'),
    ];
    await writeBox('cmp_plain', ops);

    final lazy = await Hive.openLazyBox<dynamic>('cmp_lazy');
    for (final op in ops) {
      switch (op) {
        case Put(:final key, :final value):
          await lazy.put(key, value);
        case Del(:final key):
          await lazy.delete(key);
      }
    }
    await lazy.close();

    final isoDir = Directory('${work.path}/isolated')..createSync();
    await IsolatedHive.init(isoDir.path);
    final iso = await IsolatedHive.openBox<dynamic>('cmp_isolated');
    for (final op in ops) {
      switch (op) {
        case Put(:final key, :final value):
          await iso.put(key, value);
        case Del(:final key):
          await iso.delete(key);
      }
    }
    await iso.close();

    // Encrypted IsolatedHive box: the CRC must be seeded with the key CRC
    // (hive_ce >= 2.18). Published, since the IVs make a byte comparison
    // with a normal box impossible.
    final isoEnc = await IsolatedHive.openBox<dynamic>('ce_isolated_encrypted',
        encryptionCipher: HiveAesCipher(aesKey));
    final ilog = BoxLog('ce_isolated_encrypted.hive', writer, enc, notes: [
      'Written through IsolatedHive with the AES key 00..1f.',
    ]);
    for (final op in <Op>[Put('s', 'isolated secret'), Put('n', 2.5), Del('n')]) {
      switch (op) {
        case Put(:final key, :final value):
          await isoEnc.put(key, value);
          ilog.put(key, value);
        case Del(:final key):
          await isoEnc.delete(key);
          ilog.delete(key);
      }
    }
    await isoEnc.close();

    // A box IsolatedHive 2.17.0 wrote (seed-0 CRCs, ../ce2170_isolated_encrypted.hive
    // from gen_hive_ce_2_17_0, run that generator first), continued by
    // IsolatedHive 2.26.5 after an app update: the new frames carry key-seeded
    // CRCs, the old ones keep their seed-0 CRCs.
    final old = File('${out.path}/ce2170_isolated_encrypted.hive');
    if (old.existsSync()) {
      old.copySync('${isoDir.path}/ce_mixed_seed_encrypted.hive');
      final mixed = await IsolatedHive.openBox<dynamic>('ce_mixed_seed_encrypted',
          encryptionCipher: HiveAesCipher(aesKey));
      final mlog = BoxLog('ce_mixed_seed_encrypted.hive', 'hive_ce 2.17.0, then hive_ce 2.26.5', enc,
          notes: [
            'Frames 0-3: written by IsolatedHive 2.17.0 (seed-0 CRCs, the ops of gen_hive_ce_2_17_0); '
                'frames 4-5: appended by IsolatedHive 2.26.5 (key-seeded CRCs). AES key 00..1f.',
          ]);
      mlog
        ..put('string', 'isolated secret')
        ..put('int', 7)
        ..put('list', <dynamic>[1, 'x', null])
        ..delete('int');
      for (final op in <Op>[Put('after_update', 'written by 2.26.5'), Put('string', 'overwritten after update')]) {
        final p = op as Put;
        await mixed.put(p.key, p.value);
        mlog.put(p.key, p.value);
      }
      await mixed.close();
      mlog.extra['aes_key_hex'] = aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
      mlog.extra['crc_seed'] = 'mixed';
      mlog.extra['crc_seeds'] = ['zero', 'zero', 'zero', 'zero', 'key', 'key'];
      File('${isoDir.path}/ce_mixed_seed_encrypted.hive')
          .copySync('${out.path}/ce_mixed_seed_encrypted.hive');
      mlog.writeJson(out);
    } else {
      stderr.writeln('ce2170_isolated_encrypted.hive not in the output folder: '
          'run gen_hive_ce_2_17_0 first; ce_mixed_seed_encrypted.hive not written.');
      exitCode = 1;
    }
    await IsolatedHive.close();
    ilog.extra['aes_key_hex'] = aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    ilog.extra['crc_seed'] = 'key';
    File('${isoDir.path}/ce_isolated_encrypted.hive')
        .copySync('${out.path}/ce_isolated_encrypted.hive');
    ilog.writeJson(out);

    final plain = boxFile('cmp_plain').readAsBytesSync();
    final lazyBytes = boxFile('cmp_lazy').readAsBytesSync();
    final isoBytes = File('${isoDir.path}/cmp_isolated.hive').readAsBytesSync();
    bool same(List<int> x, List<int> y) {
      if (x.length != y.length) return false;
      for (var i = 0; i < x.length; i++) {
        if (x[i] != y[i]) return false;
      }
      return true;
    }

    stdout.writeln('lazy box byte-identical to normal box: ${same(plain, lazyBytes)}');
    stdout.writeln('IsolatedHive box byte-identical to normal box: ${same(plain, isoBytes)}');
    if (!same(plain, lazyBytes) || !same(plain, isoBytes)) {
      stderr.writeln('Lazy/isolated output differs: add fixtures for it.');
      exitCode = 1;
    }
  }

  await Hive.close();
  work.deleteSync(recursive: true);
  stdout.writeln('fixtures written to ${out.path}');
  // The IsolatedHive isolate keeps the VM alive otherwise.
  exit(exitCode);
}
