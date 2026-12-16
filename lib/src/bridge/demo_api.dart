// Оффлайн-демо реализация контракта WardYouApi. Позволяет разрабатывать и
// проверять интерфейс без скомпилированного Rust. Переключатель — см.
// `api_provider.dart` (`--dart-define=wardyou.native=true`).

import '../../core/models.dart' as app;
import '../../core/wardyou_api.dart';

class DemoWardYouApi implements WardYouApi {
  DemoWardYouApi();

  bool _cancelled = false;
  app.ScanSummary? _summary;
  final List<app.QuarantineEntry> _quarantine = [];
  final List<app.AllowRule> _allowRules = [];

  static final DateTime _started = DateTime.now();

  @override
  Future<app.EngineStatus> initEngine() async {
    await Future<void>.delayed(const Duration(milliseconds: 250));
    return _status();
  }

  @override
  Future<app.EngineStatus> getStatus() async => _status();

  app.EngineStatus _status() => app.EngineStatus(
        version: '0.1.0-demo',
        initialized: true,
        databaseReady: true,
        signaturesCount: 9,
        quarantineDir: r'%APPDATA%\WardYou\quarantine',
        keyReady: true,
        scanInProgress: false,
        lastScanAt: _summary?.finishedAt,
      );

  @override
  Future<void> quickScan(void Function(app.ScanEvent) onEvent) =>
      _simulate(const ['Downloads', 'Desktop', 'Documents', 'Temp'], onEvent);

  @override
  Future<void> selectiveScan(
    List<String> paths,
    void Function(app.ScanEvent) onEvent,
  ) =>
      _simulate(paths, onEvent);

  @override
  Future<bool> cancelScan() async {
    _cancelled = true;
    return true;
  }

  @override
  Future<app.ScanSummary?> lastSummary() async => _summary;

  @override
  Future<List<app.Threat>> threats() async => _summary?.threats ?? const [];

  @override
  Future<app.SystemAudit> audit() async {
    await Future<void>.delayed(const Duration(milliseconds: 180));
    return app.SystemAudit(
      collectedAt: DateTime.now().toUtc().toIso8601String(),
      processes: const [
        app.ProcessInfo(
          pid: 8424,
          name: 'explorer.exe',
          executablePath: r'C:\Windows\explorer.exe',
          memoryBytes: 184549376,
          unusualLocation: false,
          reason: '',
        ),
        app.ProcessInfo(
          pid: 12908,
          name: 'svchost.exe',
          executablePath: r'C:\Windows\System32\svchost.exe',
          memoryBytes: 41943040,
          unusualLocation: false,
          reason: '',
        ),
        app.ProcessInfo(
          pid: 24316,
          name: 'updater.exe',
          executablePath: r'C:\Users\User\AppData\Local\Temp\updater.exe',
          memoryBytes: 12582912,
          unusualLocation: true,
          reason: 'Исполняемый файл запущен из папки Temp',
        ),
        app.ProcessInfo(
          pid: 26104,
          name: 'helper.exe',
          executablePath: r'C:\Users\User\AppData\Roaming\helper.exe',
          memoryBytes: 8388608,
          unusualLocation: true,
          reason: 'Исполняемый файл запущен из AppData\\Roaming',
        ),
      ],
      autostart: const [
        app.AutostartEntry(
          hive: 'HKCU',
          key: 'Run',
          name: 'OneDrive',
          command:
              r'"C:\Users\User\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
          location: r'Software\Microsoft\Windows\CurrentVersion\Run',
          suspicious: false,
          reason: '',
        ),
        app.AutostartEntry(
          hive: 'HKCU',
          key: 'Run',
          name: 'SysHelper',
          command: 'powershell.exe -enc ZQBjAGgAbwA=',
          location: r'Software\Microsoft\Windows\CurrentVersion\Run',
          suspicious: true,
          reason: 'Команда использует [powershell -enc]',
        ),
      ],
      unusualProcesses: 2,
      suspiciousAutostart: 1,
      note:
          'Демо-данные. Включите нативный режим для чтения реальных процессов и реестра.',
    );
  }

  Future<void> _simulate(
    List<String> roots,
    void Function(app.ScanEvent) onEvent,
  ) async {
    _cancelled = false;
    final sw = Stopwatch()..start();
    const names = [
      r'C:\Users\User\Downloads\invoice.pdf',
      r'C:\Users\User\Downloads\setup.exe',
      r'C:\Users\User\Desktop\notes.txt',
      r'C:\Users\User\Documents\report.docx',
      r'C:\Users\User\AppData\Local\Temp\loader.dll',
      r'C:\Users\User\Downloads\eicar.com',
      r'C:\Program Files\Vendor\app.exe',
    ];

    onEvent(app.ScanEvent(
      phase: app.ScanPhase.enumerating,
      currentFile: '',
      filesScanned: 0,
      filesTotal: names.length,
      bytesScanned: 0,
      speedBps: 0,
      elapsedMs: 0,
      findings: 0,
      errors: 0,
      suppressed: 0,
      message: 'Перечисление ${roots.length} расположений',
    ));
    await Future<void>.delayed(const Duration(milliseconds: 350));

    final found = <app.Threat>[];
    var errors = 0;
    for (var i = 0; i < names.length; i++) {
      if (_cancelled) break;
      await Future<void>.delayed(const Duration(milliseconds: 160));
      final path = names[i];
      app.Threat? threat;
      if (path.endsWith('eicar.com')) {
        threat = app.Threat(
          id: 'demo-eicar',
          path: path,
          kind: app.ThreatKind.knownHash,
          severity: app.Severity.critical,
          sha256:
              '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
          entropy: 5.1,
          size: 68,
          reason: 'Известный хеш: EICAR standard antivirus test file',
          detectedAt: DateTime.now().toUtc().toIso8601String(),
        );
      } else if (path.endsWith('loader.dll')) {
        threat = app.Threat(
          id: 'demo-loader',
          path: path,
          kind: app.ThreatKind.highEntropy,
          severity: app.Severity.high,
          sha256:
              '9f2c1a5d7b3e40c8a6f1d2e5b8c7a9013f4d6e2b8c0a5f7d9e1b3c4a6f8d0e2',
          entropy: 7.82,
          size: 245760,
          reason:
              'Высокая энтропия 7.82 (packed/encrypted); Исполняемый файл из Temp',
          detectedAt: DateTime.now().toUtc().toIso8601String(),
        );
      } else if (path.endsWith('setup.exe')) {
        errors++;
      }
      if (threat != null) {
        final candidate = threat;
        final allowed = _allowRules.any((rule) =>
            (rule.sha256.isNotEmpty && rule.sha256 == candidate.sha256) ||
            (rule.path.isNotEmpty && rule.path == candidate.path));
        if (allowed) {
          threat = null;
        } else {
          found.add(candidate);
        }
      }

      onEvent(app.ScanEvent(
        phase: app.ScanPhase.hashing,
        currentFile: path,
        filesScanned: i + 1,
        filesTotal: names.length,
        bytesScanned: (i + 1) * 1048576,
        speedBps: (i + 1) * 1048576 / (sw.elapsedMilliseconds / 1000 + 0.001),
        elapsedMs: sw.elapsedMilliseconds,
        findings: found.length,
        errors: errors,
        suppressed: 0,
        message: '',
        threat: threat,
      ));
    }

    final cancelled = _cancelled;
    _summary = app.ScanSummary(
      startedAt: _started.toUtc().toIso8601String(),
      finishedAt: DateTime.now().toUtc().toIso8601String(),
      filesScanned: found.isEmpty ? names.length : names.length,
      bytesScanned: names.length * 1048576,
      errors: errors,
      suppressed: 0,
      cancelled: cancelled,
      threats: found,
    );

    onEvent(app.ScanEvent(
      phase: cancelled ? app.ScanPhase.cancelled : app.ScanPhase.done,
      currentFile: '',
      filesScanned: names.length,
      filesTotal: names.length,
      bytesScanned: names.length * 1048576,
      speedBps: 0,
      elapsedMs: sw.elapsedMilliseconds,
      findings: found.length,
      errors: errors,
      suppressed: 0,
      message: cancelled
          ? 'Сканирование отменено — сохранены частичные результаты'
          : 'Сканирование завершено: ${found.length} обнаружений',
    ));
  }

  @override
  Future<app.QuarantineResult> quarantineFile(
      String path, String reason) async {
    await Future<void>.delayed(const Duration(milliseconds: 200));
    final now = DateTime.now().toUtc().toIso8601String();
    final entry = app.QuarantineEntry(
      id: DateTime.now().microsecondsSinceEpoch.toString(),
      originalPath: path,
      fileName: path.split(RegExp(r'[\\/]')).last,
      size: 68,
      reason: reason,
      sha256:
          '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
      quarantinedAt: now,
      encrypted: true,
    );
    _quarantine.add(entry);
    return app.QuarantineResult(
      entry: entry,
      success: true,
      message: 'Файл зашифрован (AES-256-GCM) и перемещён в карантин',
    );
  }

  @override
  Future<String> restoreQuarantine(String id) async {
    final index = _quarantine.indexWhere((e) => e.id == id);
    if (index < 0) throw StateError('Запись карантина не найдена');
    final path = _quarantine.removeAt(index).originalPath;
    return path;
  }

  @override
  Future<void> deleteQuarantine(String id) async {
    _quarantine.removeWhere((e) => e.id == id);
  }

  @override
  Future<List<app.QuarantineEntry>> listQuarantine() async =>
      List.unmodifiable(_quarantine);

  @override
  Future<app.AllowRule> addAllowRule({
    required String sha256,
    required String path,
    required app.AllowReason reason,
    required String note,
  }) async {
    final rule = app.AllowRule(
      id: DateTime.now().microsecondsSinceEpoch.toString(),
      scope: sha256.isNotEmpty ? app.AllowScope.hash : app.AllowScope.path,
      reason: reason,
      sha256: sha256,
      path: path,
      fileName: path.isEmpty ? '' : path.split(RegExp(r'[\\/]')).last,
      note: note,
      createdAt: DateTime.now().toUtc().toIso8601String(),
    );
    _allowRules.add(rule);
    return rule;
  }

  @override
  Future<List<app.AllowRule>> listAllowRules() async =>
      List.unmodifiable(_allowRules);

  @override
  Future<void> removeAllowRule(String id) async {
    _allowRules.removeWhere((rule) => rule.id == id);
  }

  @override
  Future<void> deleteDetectedFile({
    required String path,
    required String expectedSha256,
  }) async {
    // Демо-режим не трогает реальный диск.
    await Future<void>.delayed(const Duration(milliseconds: 120));
  }
}
