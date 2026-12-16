// Адаптер между сгенерированными FRB v2 моделью/ streams и чистыми
// Dart-моделями приложения. Файл не меняется при повторной генерации.

import '../../core/models.dart' as app;
import '../../core/wardyou_api.dart';
import '../api.dart' as gen;
import '../frb_generated.dart' as entry;
// FRB кладёт сгенерированные классы данных в отдельный файл models.dart.
import '../models.dart' as gen;

class RealWardYouApi implements WardYouApi {
  const RealWardYouApi();

  static Future<void>? _bridgeInit;

  /// FRB-рантайм инициализируется один раз на процесс.
  static Future<void> ensureBridgeInitialized() =>
      _bridgeInit ??= entry.WardyouCore.init();

  Future<void> get _ready => ensureBridgeInitialized();

  @override
  Future<app.EngineStatus> initEngine() async {
    await _ready;
    return _status(await gen.initEngine());
  }

  @override
  Future<app.EngineStatus> getStatus() async {
    await _ready;
    return _status(await gen.getStatus());
  }

  @override
  Future<void> quickScan(void Function(app.ScanEvent) onEvent) async {
    await _ready;
    await _consume(gen.quickScan(), onEvent);
  }

  @override
  Future<void> selectiveScan(
    List<String> paths,
    void Function(app.ScanEvent) onEvent,
  ) async {
    await _ready;
    await _consume(gen.selectiveScan(paths: paths), onEvent);
  }

  /// В FRB v2 `StreamSink<T>` на стороне Rust становится `Stream<T>` в Dart.
  Future<void> _consume(
    Stream<gen.ScanEvent> stream,
    void Function(app.ScanEvent) onEvent,
  ) async {
    await for (final event in stream) {
      onEvent(_event(event));
    }
  }

  @override
  Future<bool> cancelScan() async {
    await _ready;
    return gen.cancelScan();
  }

  @override
  Future<app.ScanSummary?> lastSummary() async {
    await _ready;
    final value = await gen.getLastSummary();
    return value == null ? null : _summary(value);
  }

  @override
  Future<List<app.Threat>> threats() async {
    await _ready;
    return (await gen.getThreats()).map(_threat).toList();
  }

  @override
  Future<app.SystemAudit> audit() async {
    await _ready;
    return _audit(await gen.getAudit());
  }

  @override
  Future<app.QuarantineResult> quarantineFile(
      String path, String reason) async {
    await _ready;
    final result = await gen.quarantineFile(path: path, reason: reason);
    return app.QuarantineResult(
      entry: _entry(result.entry),
      success: result.success,
      message: result.message,
    );
  }

  @override
  Future<String> restoreQuarantine(String id) async {
    await _ready;
    return gen.restoreQuarantine(id: id);
  }

  @override
  Future<void> deleteQuarantine(String id) async {
    await _ready;
    return gen.deleteQuarantine(id: id);
  }

  @override
  Future<List<app.QuarantineEntry>> listQuarantine() async {
    await _ready;
    return (await gen.listQuarantine()).map(_entry).toList();
  }

  @override
  Future<app.AllowRule> addAllowRule({
    required String sha256,
    required String path,
    required app.AllowReason reason,
    required String note,
  }) async {
    await _ready;
    final rule = await gen.addAllowRule(
      sha256: sha256,
      path: path,
      reason: _toGeneratedReason(reason),
      note: note,
    );
    return _allowRule(rule);
  }

  @override
  Future<List<app.AllowRule>> listAllowRules() async {
    await _ready;
    return (await gen.listAllowRules()).map(_allowRule).toList();
  }

  @override
  Future<void> removeAllowRule(String id) async {
    await _ready;
    return gen.removeAllowRule(id: id);
  }

  @override
  Future<void> deleteDetectedFile({
    required String path,
    required String expectedSha256,
  }) async {
    await _ready;
    return gen.deleteDetectedFile(
      path: path,
      expectedSha256: expectedSha256,
    );
  }

  // ------------------------------------------------------------------ mappings
  // FRB сохраняет порядок вариантов перечислений Rust, поэтому индексы совпадают.

  app.EngineStatus _status(gen.EngineStatus s) => app.EngineStatus(
        version: s.version,
        initialized: s.initialized,
        databaseReady: s.databaseReady,
        signaturesCount: s.signaturesCount,
        quarantineDir: s.quarantineDir,
        keyReady: s.keyReady,
        scanInProgress: s.scanInProgress,
        lastScanAt: s.lastScanAt,
      );

  app.ScanPhase _phase(gen.ScanPhase value) =>
      app.ScanPhase.values[value.index];

  app.ThreatKind _kind(gen.ThreatKind value) =>
      app.ThreatKind.values[value.index];

  app.Severity _severity(gen.Severity value) =>
      app.Severity.values[value.index];

  app.Threat _threat(gen.Threat t) => app.Threat(
        id: t.id,
        path: t.path,
        kind: _kind(t.kind),
        severity: _severity(t.severity),
        sha256: t.sha256,
        entropy: t.entropy,
        size: t.size,
        reason: t.reason,
        detectedAt: t.detectedAt,
      );

  app.ScanEvent _event(gen.ScanEvent e) => app.ScanEvent(
        phase: _phase(e.phase),
        currentFile: e.currentFile,
        filesScanned: e.filesScanned,
        filesTotal: e.filesTotal,
        bytesScanned: e.bytesScanned,
        speedBps: e.speedBps,
        elapsedMs: e.elapsedMs,
        findings: e.findings,
        errors: e.errors,
        suppressed: e.suppressed,
        message: e.message,
        threat: e.threat == null ? null : _threat(e.threat!),
      );

  app.ScanSummary _summary(gen.ScanSummary s) => app.ScanSummary(
        startedAt: s.startedAt,
        finishedAt: s.finishedAt,
        filesScanned: s.filesScanned,
        bytesScanned: s.bytesScanned,
        errors: s.errors,
        suppressed: s.suppressed,
        cancelled: s.cancelled,
        threats: s.threats.map(_threat).toList(),
      );

  app.SystemAudit _audit(gen.SystemAudit a) => app.SystemAudit(
        collectedAt: a.collectedAt,
        processes: a.processes
            .map(
              (p) => app.ProcessInfo(
                pid: p.pid,
                name: p.name,
                executablePath: p.executablePath,
                memoryBytes: p.memoryBytes,
                unusualLocation: p.unusualLocation,
                reason: p.reason,
              ),
            )
            .toList(),
        autostart: a.autostart
            .map(
              (e) => app.AutostartEntry(
                hive: e.hive,
                key: e.key,
                name: e.name,
                command: e.command,
                location: e.location,
                suspicious: e.suspicious,
                reason: e.reason,
              ),
            )
            .toList(),
        unusualProcesses: a.unusualProcesses,
        suspiciousAutostart: a.suspiciousAutostart,
        note: a.note,
      );

  app.QuarantineEntry _entry(gen.QuarantineEntry e) => app.QuarantineEntry(
        id: e.id,
        originalPath: e.originalPath,
        fileName: e.fileName,
        size: e.size,
        reason: e.reason,
        sha256: e.sha256,
        quarantinedAt: e.quarantinedAt,
        encrypted: e.encrypted,
      );

  gen.AllowReason _toGeneratedReason(app.AllowReason reason) =>
      gen.AllowReason.values[reason.index];

  app.AllowReason _allowReason(gen.AllowReason reason) =>
      app.AllowReason.values[reason.index];

  app.AllowScope _allowScope(gen.AllowScope scope) =>
      app.AllowScope.values[scope.index];

  app.AllowRule _allowRule(gen.AllowRule rule) => app.AllowRule(
        id: rule.id,
        scope: _allowScope(rule.scope),
        reason: _allowReason(rule.reason),
        sha256: rule.sha256,
        path: rule.path,
        fileName: rule.fileName,
        note: rule.note,
        createdAt: rule.createdAt,
      );
}
