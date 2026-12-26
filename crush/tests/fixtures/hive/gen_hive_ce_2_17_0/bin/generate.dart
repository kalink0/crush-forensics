/// Writes encrypted boxes with hive_ce 2.17.0.
///
/// In hive_ce 2.11.0 - 2.17.x, IsolatedHive encrypts the value in the
/// calling isolate and hands the bytes to the backend isolate, which writes
/// the frame without a cipher: the CRC is seeded with 0 instead of the key
/// CRC. hive_ce >= 2.18 still reads such frames (BinaryReaderImpl.readFrame
/// falls back to seed 0 when a key CRC is given).
///
/// ce2170_isolated_encrypted.hive: written through IsolatedHive (seed 0).
/// ce2170_encrypted.hive: the same values through Hive.openBox (key seed),
/// for comparison.
///
/// Usage (from this folder): dart run bin/generate.dart <output dir>
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:hive_ce/hive_ce.dart';
import 'package:hive_fixture_common/expected.dart';

const writer = 'hive_ce 2.17.0';

/// Fixed AES key: bytes 0x00..0x1F.
final aesKey = Uint8List.fromList(List.generate(32, (i) => i));

Map<String, Object?>? customEncoder(Object v) => null;

Future<void> main(List<String> args) async {
  final out = Directory(args.single)..createSync(recursive: true);
  final work = Directory.systemTemp.createTempSync('hive_ce_2170_');
  final enc = ValueEncoder(Flavor.hiveCe, customEncoder);
  final keyHex = aesKey.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  final values = <String, Object?>{
    'string': 'isolated secret',
    'int': 7,
    'list': <dynamic>[1, 'x', null],
  };

  // Through IsolatedHive.
  final isoDir = Directory('${work.path}/isolated')..createSync();
  await IsolatedHive.init(isoDir.path);
  final iso = await IsolatedHive.openBox<dynamic>('ce2170_isolated_encrypted',
      encryptionCipher: HiveAesCipher(aesKey));
  final ilog = BoxLog('ce2170_isolated_encrypted.hive', writer, enc, notes: [
    'Written through IsolatedHive with AES key 00..1f; frame CRCs use seed 0 although the values are encrypted.',
  ]);
  for (final e in values.entries) {
    await iso.put(e.key, e.value);
    ilog.put(e.key, e.value);
  }
  await iso.delete('int');
  ilog.delete('int');
  await iso.close();
  await IsolatedHive.close();
  ilog.extra['aes_key_hex'] = keyHex;
  ilog.extra['crc_seed'] = 'zero';
  File('${isoDir.path}/ce2170_isolated_encrypted.hive')
      .copySync('${out.path}/ce2170_isolated_encrypted.hive');
  ilog.writeJson(out);

  // Through Hive.openBox.
  Hive.init(work.path);
  final box = await Hive.openBox<dynamic>('ce2170_encrypted',
      encryptionCipher: HiveAesCipher(aesKey));
  final log = BoxLog('ce2170_encrypted.hive', writer, enc, notes: [
    'Same values through Hive.openBox with AES key 00..1f; frame CRCs use the key CRC as seed.',
  ]);
  for (final e in values.entries) {
    await box.put(e.key, e.value);
    log.put(e.key, e.value);
  }
  await box.delete('int');
  log.delete('int');
  await box.close();
  await Hive.close();
  log.extra['aes_key_hex'] = keyHex;
  log.extra['crc_seed'] = 'key';
  File('${work.path}/ce2170_encrypted.hive')
      .copySync('${out.path}/ce2170_encrypted.hive');
  log.writeJson(out);

  work.deleteSync(recursive: true);
  stdout.writeln('fixtures written to ${out.path}');
  exit(exitCode);
}
