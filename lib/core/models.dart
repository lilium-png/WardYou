// Pure Dart mirrors of the Rust data contracts. The UI only ever sees these
// types; generated bridge classes are converted in `src/bridge/real_api.dart`.

enum ScanPhase {
  idle,
  enumerating,
  hashing,
  analyzing,
  finishing,
  cancelled,
  done,
  failed,
}

enum ThreatKind {
  knownHash,
  highEntropy,
  suspiciousSignature,
  suspiciousLocation,
}

enum Severity {
  info,
  low,
  medium,
  high,
  critical,
}

extension SeverityX on Severity {
  String get label => switch (this) {
        Severity.info => 'Инфо',
        Severity.low => 'Низкий',
        Severity.medium => 'Средний',
        Severity.high => 'Высокий',
        Severity.critical => 'Критический',
      };

  int get rank => switch (this) {
        Severity.info => 0,
        Severity.low => 1,
        Severity.medium => 2,
        Severity.high => 3,
        Severity.critical => 4,
      };
}

extension ThreatKindX on ThreatKind {
  String get label => switch (this) {
        ThreatKind.knownHash => 'Известный хеш',
        ThreatKind.highEntropy => 'Высокая энтропия',
        ThreatKind.suspiciousSignature => 'Сигнатура',
        ThreatKind.suspiciousLocation => 'Подозрительный путь',
      };
}

extension ScanPhaseX on ScanPhase {
  String get label => switch (this) {
        ScanPhase.idle => 'Готов к сканированию',
        ScanPhase.enumerating => 'Перечисление файлов',
        ScanPhase.hashing => 'Хеширование',
        ScanPhase.analyzing => 'Анализ',
        ScanPhase.finishing => 'Завершение',
        ScanPhase.cancelled => 'Отменено',
        ScanPhase.done => 'Завершено',
        ScanPhase.failed => 'Ошибка',
      };

  bool get isRunning => switch (this) {
        ScanPhase.enumerating ||
        ScanPhase.hashing ||
        ScanPhase.analyzing ||
        ScanPhase.finishing =>
          true,
        _ => false,
      };
}

class EngineStatus {
  const EngineStatus({
    required this.version,
    required this.initialized,
    required this.databaseReady,
    required this.signaturesCount,
    required this.quarantineDir,
    required this.keyReady,
    required this.scanInProgress,
    this.lastScanAt,
  });

  final String version;
  final bool initialized;
  final bool databaseReady;
  final int signaturesCount;
  final String quarantineDir;
  final bool keyReady;
  final bool scanInProgress;
  final String? lastScanAt;
}

class Threat {
  const Threat({
    required this.id,
    required this.path,
    required this.kind,
    required this.severity,
    required this.sha256,
    required this.entropy,
    required this.size,
    required this.reason,
    required this.detectedAt,
  });

  final String id;
  final String path;
  final ThreatKind kind;
  final Severity severity;
  final String sha256;
  final double entropy;
  final int size;
  final String reason;
  final String detectedAt;

  String get fileName => path.split(RegExp(r'[\\/]')).last;
}

class ScanEvent {
  const ScanEvent({
    required this.phase,
    required this.currentFile,
    required this.filesScanned,
    required this.filesTotal,
    required this.bytesScanned,
    required this.speedBps,
    required this.elapsedMs,
    required this.findings,
    required this.errors,
    required this.suppressed,
    required this.message,
    this.threat,
  });

  final ScanPhase phase;
  final String currentFile;
  final int filesScanned;
  final int filesTotal;
  final int bytesScanned;
  final double speedBps;
  final int elapsedMs;
  final int findings;
  final int errors;
  final int suppressed;
  final String message;
  final Threat? threat;

  double get progress => filesTotal <= 0
      ? 0.0
      : (filesScanned / filesTotal).clamp(0.0, 1.0).toDouble();
}

class ScanSummary {
  const ScanSummary({
    required this.startedAt,
    required this.finishedAt,
    required this.filesScanned,
    required this.bytesScanned,
    required this.errors,
    required this.suppressed,
    required this.cancelled,
    required this.threats,
  });

  final String startedAt;
  final String finishedAt;
  final int filesScanned;
  final int bytesScanned;
  final int errors;
  final int suppressed;
  final bool cancelled;
  final List<Threat> threats;
}

class ProcessInfo {
  const ProcessInfo({
    required this.pid,
    required this.name,
    required this.executablePath,
    required this.memoryBytes,
    required this.unusualLocation,
    required this.reason,
  });

  final int pid;
  final String name;
  final String executablePath;
  final int memoryBytes;
  final bool unusualLocation;
  final String reason;
}

class AutostartEntry {
  const AutostartEntry({
    required this.hive,
    required this.key,
    required this.name,
    required this.command,
    required this.location,
    required this.suspicious,
    required this.reason,
  });

  final String hive;
  final String key;
  final String name;
  final String command;
  final String location;
  final bool suspicious;
  final String reason;
}

class SystemAudit {
  const SystemAudit({
    required this.collectedAt,
    required this.processes,
    required this.autostart,
    required this.unusualProcesses,
    required this.suspiciousAutostart,
    required this.note,
  });

  final String collectedAt;
  final List<ProcessInfo> processes;
  final List<AutostartEntry> autostart;
  final int unusualProcesses;
  final int suspiciousAutostart;
  final String note;
}

class QuarantineEntry {
  const QuarantineEntry({
    required this.id,
    required this.originalPath,
    required this.fileName,
    required this.size,
    required this.reason,
    required this.sha256,
    required this.quarantinedAt,
    required this.encrypted,
  });

  final String id;
  final String originalPath;
  final String fileName;
  final int size;
  final String reason;
  final String sha256;
  final String quarantinedAt;
  final bool encrypted;
}

class QuarantineResult {
  const QuarantineResult({
    required this.entry,
    required this.success,
    required this.message,
  });

  final QuarantineEntry entry;
  final bool success;
  final String message;
}

enum AllowReason {
  approvedOnDevice,
  falsePositive,
  allowed,
}

enum AllowScope {
  hash,
  path,
}

extension AllowReasonX on AllowReason {
  String get label => switch (this) {
        AllowReason.approvedOnDevice => 'Одобрено на устройстве',
        AllowReason.falsePositive => 'Ложный детект',
        AllowReason.allowed => 'Разрешено',
      };
}

class AllowRule {
  const AllowRule({
    required this.id,
    required this.scope,
    required this.reason,
    required this.sha256,
    required this.path,
    required this.fileName,
    required this.note,
    required this.createdAt,
  });

  final String id;
  final AllowScope scope;
  final AllowReason reason;
  final String sha256;
  final String path;
  final String fileName;
  final String note;
  final String createdAt;
}

String formatBytes(num bytes) {
  if (bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  var value = bytes.toDouble();
  var index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return '${value.toStringAsFixed(value >= 100 ? 0 : 1)} ${units[index]}';
}

String formatSpeed(num bytesPerSecond) => '${formatBytes(bytesPerSecond)}/s';

String formatDuration(int milliseconds) {
  final seconds = milliseconds ~/ 1000;
  final minutes = seconds ~/ 60;
  final rest = seconds % 60;
  if (minutes == 0) return '$rest с';
  return '$minutes м $rest с';
}

String formatTime(String? iso) {
  if (iso == null || iso.isEmpty) return 'никогда';
  final parsed = DateTime.tryParse(iso)?.toLocal();
  if (parsed == null) return iso;
  return '${_two(parsed.day)}.${_two(parsed.month)}.${parsed.year} '
      '${_two(parsed.hour)}:${_two(parsed.minute)}';
}

String _two(int value) => value.toString().padLeft(2, '0');
