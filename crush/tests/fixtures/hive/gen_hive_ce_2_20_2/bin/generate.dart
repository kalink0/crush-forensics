/// Writes DateTime (type 18) and Duration (type 20) with hive_ce 2.20.2.
///
/// Up to 2.20.x both are stored as whole milliseconds (writeInt); from
/// 2.21.0 the float64 carries the microseconds as a fraction.
///
/// Usage (from this folder): dart run bin/generate.dart <output dir>
library;

import 'dart:io';

import 'package:hive_ce/hive_ce.dart';
import 'package:hive_fixture_common/expected.dart';

const writer = 'hive_ce 2.20.2';

Map<String, Object?>? customEncoder(Object v) {
  if (v is List) return null;
  if (v is DateTime) {
    return {
      'type': 18,
      'us': v.microsecondsSinceEpoch.toString(),
      'is_utc': v.isUtc,
      'encoding': 'ms',
    };
  }
  if (v is Duration) {
    return {'type': 20, 'us': v.inMicroseconds.toString(), 'encoding': 'ms'};
  }
  return null;
}

Future<void> main(List<String> args) async {
  final out = Directory(args.single)..createSync(recursive: true);
  final work = Directory.systemTemp.createTempSync('hive_ce_2202_');
  Hive.init(work.path);
  final enc = ValueEncoder(Flavor.hiveCe, customEncoder);
  final log = BoxLog('ce2202_datetime_duration.hive', writer, enc, notes: [
    'hive_ce <= 2.20 stores type 18 and type 20 as whole milliseconds; sub-millisecond parts of the input are not stored.',
  ]);
  final box = await Hive.openBox<dynamic>('ce2202_datetime_duration');
  final values = <String, Object>{
    'datetime_utc': DateTime.utc(2024, 2, 29, 13, 45, 30, 123),
    'datetime_local': DateTime.fromMillisecondsSinceEpoch(1700000000123),
    'datetime_utc_sub_ms': DateTime.utc(2024, 2, 29, 13, 45, 30, 123, 456),
    'datetime_pre_epoch': DateTime.utc(1950, 6, 15, 8, 30, 0, 250),
    'duration': const Duration(hours: 1, milliseconds: 5),
    'duration_sub_ms': const Duration(milliseconds: 5, microseconds: 999),
    'duration_neg': const Duration(milliseconds: -1500),
  };
  for (final e in values.entries) {
    await box.put(e.key, e.value);
    log.put(e.key, e.value);
  }
  await box.close();
  await Hive.close();
  File('${work.path}/ce2202_datetime_duration.hive')
      .copySync('${out.path}/ce2202_datetime_duration.hive');
  log.writeJson(out);
  work.deleteSync(recursive: true);
  stdout.writeln('fixtures written to ${out.path}');
  exit(exitCode);
}
