/// App-style model classes whose adapters hive_ce_generator writes
/// (models.g.dart), plus one hand-written adapter and one ignored type ID.
///
/// Declared type IDs and the IDs Hive CE stores for them
/// (TypeRegistryImpl.calculateTypeId, external adapters):
///   0 -> 32, 1 -> 33, 223 -> 255 (largest one-byte ID),
///   224 -> 320 and 1000 -> 1096 (written as type-ID extension 21 + uint16),
///   40 -> 72 (hand-written adapter), 50 -> 82 (ignored type, no payload).
library;

import 'package:hive_ce/hive_ce.dart';

part 'models.g.dart';

@HiveType(typeId: 0)
class Contact extends HiveObject {
  Contact(this.name, this.phone, this.age, this.lastSeen, this.tags, this.scores,
      this.nickname);

  @HiveField(0)
  String name;

  @HiveField(1)
  String? phone;

  @HiveField(2)
  int age;

  @HiveField(3)
  DateTime lastSeen;

  @HiveField(4)
  List<String> tags;

  @HiveField(5)
  Map<String, double> scores;

  // Field index 6 is unused on purpose: indices need not be contiguous.
  @HiveField(7)
  String? nickname;
}

@HiveType(typeId: 1)
enum Mood {
  @HiveField(0)
  happy,
  @HiveField(1)
  sad,
  @HiveField(5)
  angry,
}

@HiveType(typeId: 223)
class EdgeLow {
  EdgeLow(this.v);

  @HiveField(0)
  int v;
}

@HiveType(typeId: 224)
class EdgeExt {
  EdgeExt(this.label, this.flag);

  @HiveField(0)
  String label;

  @HiveField(1)
  bool flag;
}

@HiveType(typeId: 1000)
class Note {
  Note(this.text, this.author, this.moods, this.extra);

  @HiveField(0)
  String text;

  @HiveField(1)
  Contact? author;

  @HiveField(2)
  List<Mood> moods;

  @HiveField(3)
  EdgeExt? extra;
}

/// A value an app serialises with its own hand-written adapter, not in the
/// generator's field layout: a uint32 counter followed by UTF-8 text without
/// a length.
class RawBlob {
  RawBlob(this.counter, this.text);
  final int counter;
  final String text;
}

class RawBlobAdapter extends TypeAdapter<RawBlob> {
  @override
  final int typeId = 40;

  @override
  RawBlob read(BinaryReader reader) {
    final counter = reader.readUint32();
    final text = reader.readString(reader.availableBytes);
    return RawBlob(counter, text);
  }

  @override
  void write(BinaryWriter writer, RawBlob obj) {
    writer.writeUint32(obj.counter);
    writer.writeString(obj.text, writeByteCount: false);
  }
}

/// A type registered through Hive.ignoreTypeId: written as the type ID only.
class Legacy {
  const Legacy();
}
