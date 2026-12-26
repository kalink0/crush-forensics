// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'models.dart';

// **************************************************************************
// TypeAdapterGenerator
// **************************************************************************

class ContactAdapter extends TypeAdapter<Contact> {
  @override
  final typeId = 0;

  @override
  Contact read(BinaryReader reader) {
    final numOfFields = reader.readByte();
    dynamic field0, field1, field2, field3, field4, field5, field7;
    for (var i = 0; i < numOfFields; i++) {
      switch (reader.readByte()) {
        case 0:
          field0 = reader.read();
        case 1:
          field1 = reader.read();
        case 2:
          field2 = reader.read();
        case 3:
          field3 = reader.read();
        case 4:
          field4 = reader.read();
        case 5:
          field5 = reader.read();
        case 7:
          field7 = reader.read();
        default:
          reader.read();
      }
    }
    return Contact(
      field0 as String,
      field1 as String?,
      (field2 as num).toInt(),
      field3 as DateTime,
      (field4 as List).cast<String>(),
      (field5 as Map).cast<String, double>(),
      field7 as String?,
    );
  }

  @override
  void write(BinaryWriter writer, Contact obj) {
    writer
      ..writeByte(7)
      ..writeByte(0)
      ..write(obj.name)
      ..writeByte(1)
      ..write(obj.phone)
      ..writeByte(2)
      ..write(obj.age)
      ..writeByte(3)
      ..write(obj.lastSeen)
      ..writeByte(4)
      ..write(obj.tags)
      ..writeByte(5)
      ..write(obj.scores)
      ..writeByte(7)
      ..write(obj.nickname);
  }

  @override
  int get hashCode => typeId.hashCode;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is ContactAdapter &&
          runtimeType == other.runtimeType &&
          typeId == other.typeId;
}

class EdgeLowAdapter extends TypeAdapter<EdgeLow> {
  @override
  final typeId = 223;

  @override
  EdgeLow read(BinaryReader reader) {
    final numOfFields = reader.readByte();
    dynamic field0;
    for (var i = 0; i < numOfFields; i++) {
      switch (reader.readByte()) {
        case 0:
          field0 = reader.read();
        default:
          reader.read();
      }
    }
    return EdgeLow(
      (field0 as num).toInt(),
    );
  }

  @override
  void write(BinaryWriter writer, EdgeLow obj) {
    writer
      ..writeByte(1)
      ..writeByte(0)
      ..write(obj.v);
  }

  @override
  int get hashCode => typeId.hashCode;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is EdgeLowAdapter &&
          runtimeType == other.runtimeType &&
          typeId == other.typeId;
}

class EdgeExtAdapter extends TypeAdapter<EdgeExt> {
  @override
  final typeId = 224;

  @override
  EdgeExt read(BinaryReader reader) {
    final numOfFields = reader.readByte();
    dynamic field0, field1;
    for (var i = 0; i < numOfFields; i++) {
      switch (reader.readByte()) {
        case 0:
          field0 = reader.read();
        case 1:
          field1 = reader.read();
        default:
          reader.read();
      }
    }
    return EdgeExt(
      field0 as String,
      field1 as bool,
    );
  }

  @override
  void write(BinaryWriter writer, EdgeExt obj) {
    writer
      ..writeByte(2)
      ..writeByte(0)
      ..write(obj.label)
      ..writeByte(1)
      ..write(obj.flag);
  }

  @override
  int get hashCode => typeId.hashCode;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is EdgeExtAdapter &&
          runtimeType == other.runtimeType &&
          typeId == other.typeId;
}

class NoteAdapter extends TypeAdapter<Note> {
  @override
  final typeId = 1000;

  @override
  Note read(BinaryReader reader) {
    final numOfFields = reader.readByte();
    dynamic field0, field1, field2, field3;
    for (var i = 0; i < numOfFields; i++) {
      switch (reader.readByte()) {
        case 0:
          field0 = reader.read();
        case 1:
          field1 = reader.read();
        case 2:
          field2 = reader.read();
        case 3:
          field3 = reader.read();
        default:
          reader.read();
      }
    }
    return Note(
      field0 as String,
      field1 as Contact?,
      (field2 as List).cast<Mood>(),
      field3 as EdgeExt?,
    );
  }

  @override
  void write(BinaryWriter writer, Note obj) {
    writer
      ..writeByte(4)
      ..writeByte(0)
      ..write(obj.text)
      ..writeByte(1)
      ..write(obj.author)
      ..writeByte(2)
      ..write(obj.moods)
      ..writeByte(3)
      ..write(obj.extra);
  }

  @override
  int get hashCode => typeId.hashCode;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is NoteAdapter &&
          runtimeType == other.runtimeType &&
          typeId == other.typeId;
}

class MoodAdapter extends TypeAdapter<Mood> {
  @override
  final typeId = 1;

  @override
  Mood read(BinaryReader reader) {
    switch (reader.readByte()) {
      case 0:
        return Mood.happy;
      case 1:
        return Mood.sad;
      case 5:
        return Mood.angry;
      default:
        return Mood.happy;
    }
  }

  @override
  void write(BinaryWriter writer, Mood obj) {
    switch (obj) {
      case Mood.happy:
        writer.writeByte(0);
      case Mood.sad:
        writer.writeByte(1);
      case Mood.angry:
        writer.writeByte(5);
    }
  }

  @override
  int get hashCode => typeId.hashCode;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is MoodAdapter &&
          runtimeType == other.runtimeType &&
          typeId == other.typeId;
}
