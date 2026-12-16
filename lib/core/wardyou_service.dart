import 'dart:async';

import 'package:flutter/foundation.dart';

import 'models.dart';
import 'wardyou_api.dart';

/// Single source of truth for the whole UI.
class WardYouService extends ChangeNotifier {
  WardYouService(this._api);

  final WardYouApi _api;

  EngineStatus? status;
  ScanPhase phase = ScanPhase.idle;
  ScanEvent? lastEvent;
  List<Threat> threats = const [];
  ScanSummary? lastSummary;
  SystemAudit? audit;
  List<QuarantineEntry> quarantine = const [];
  List<AllowRule> allowRules = const [];
  String? error;
  bool busy = false;

  bool get isScanning => phase.isRunning;

  int get threatCount => threats.length;

  Future<void> initialize() async {
    busy = true;
    error = null;
    notifyListeners();
    try {
      status = await _api.initEngine();
      // Восстанавливаем результаты прошлого сканирования, чтобы они не
      // исчезали после перезапуска приложения.
      final previous = await _api.lastSummary();
      if (previous != null) {
        lastSummary = previous;
        threats = previous.threats;
      }
      await refreshAll();
    } catch (e) {
      error = 'Не удалось инициализировать движок: $e';
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  Future<void> refreshAll() async {
    await Future.wait([
      refreshAudit(),
      refreshQuarantine(),
      refreshAllowRules(),
    ]);
  }

  Future<void> refreshAudit() async {
    try {
      audit = await _api.audit();
      notifyListeners();
    } catch (e) {
      error = 'Аудит системы недоступен: $e';
      notifyListeners();
    }
  }

  Future<void> refreshQuarantine() async {
    try {
      quarantine = await _api.listQuarantine();
      notifyListeners();
    } catch (e) {
      error = 'Не удалось прочитать карантин: $e';
      notifyListeners();
    }
  }

  Future<void> refreshAllowRules() async {
    try {
      allowRules = await _api.listAllowRules();
      notifyListeners();
    } catch (e) {
      error = 'Не удалось прочитать правила разрешений: $e';
      notifyListeners();
    }
  }

  /// Действие 1: одобрить файл на этом устройстве (правило по SHA-256).
  Future<void> approveOnDevice(Threat threat) => _applyRule(
      threat, AllowReason.approvedOnDevice, 'Одобрено пользователем');

  /// Действие 2: отметить срабатывание как ложное (правило по SHA-256).
  Future<void> markFalsePositive(Threat threat) => _applyRule(
        threat,
        AllowReason.falsePositive,
        'Ложное срабатывание: ${threat.kind.label}',
      );

  /// Действие 3: разрешить конкретный путь, без привязки к хешу.
  Future<void> allowPath(Threat threat) => _applyRule(
        threat,
        AllowReason.allowed,
        'Разрешён путь: ${threat.path}',
        useHash: false,
      );

  Future<void> _applyRule(
    Threat threat,
    AllowReason reason,
    String note, {
    bool useHash = true,
  }) async {
    try {
      await _api.addAllowRule(
        sha256: useHash ? threat.sha256 : '',
        path: useHash ? '' : threat.path,
        reason: reason,
        note: note,
      );
      // Убираем находку из текущего списка — правило уже действует.
      threats = threats.where((item) => item.id != threat.id).toList();
      await refreshAllowRules();
    } catch (e) {
      error = 'Не удалось добавить правило: $e';
      notifyListeners();
      rethrow;
    }
  }

  /// Действие 4: удалить найденный файл с проверкой контрольной суммы.
  Future<void> deleteDetected(Threat threat) async {
    try {
      await _api.deleteDetectedFile(
        path: threat.path,
        expectedSha256: threat.sha256,
      );
      threats = threats.where((item) => item.id != threat.id).toList();
      notifyListeners();
    } catch (e) {
      error = 'Не удалось удалить файл: $e';
      notifyListeners();
      rethrow;
    }
  }

  Future<void> removeAllowRule(String id) async {
    try {
      await _api.removeAllowRule(id);
      await refreshAllowRules();
    } catch (e) {
      error = 'Не удалось удалить правило: $e';
      notifyListeners();
    }
  }

  Future<void> startQuickScan() async {
    await _runScan((onEvent) => _api.quickScan(onEvent));
  }

  Future<void> startSelectiveScan(List<String> paths) async {
    if (paths.isEmpty) {
      error = 'Выберите хотя бы одну папку';
      notifyListeners();
      return;
    }
    await _runScan((onEvent) => _api.selectiveScan(paths, onEvent));
  }

  Future<void> _runScan(
      Future<void> Function(void Function(ScanEvent)) start) async {
    if (isScanning) return;
    error = null;
    threats = const [];
    lastEvent = null;
    phase = ScanPhase.enumerating;
    notifyListeners();

    try {
      await start((event) {
        lastEvent = event;
        phase = event.phase;
        final found = event.threat;
        if (found != null) {
          threats = [...threats, found];
        }
        notifyListeners();
      });
      final summary = await _api.lastSummary();
      if (summary != null) {
        lastSummary = summary;
        threats = summary.threats;
      }
      status = await _api.getStatus();
    } catch (e) {
      error = 'Сканирование прервано: $e';
      phase = ScanPhase.failed;
    }
    notifyListeners();
  }

  Future<void> cancel() async {
    if (await _api.cancelScan()) {
      phase = ScanPhase.cancelled;
      notifyListeners();
    }
  }

  Future<QuarantineResult> quarantineThreat(Threat threat) async {
    try {
      final result = await _api.quarantineFile(
        threat.path,
        '${threat.kind.label}: ${threat.reason}',
      );
      await refreshQuarantine();
      return result;
    } catch (e) {
      error = 'Не удалось поместить файл в карантин: $e';
      notifyListeners();
      rethrow;
    }
  }

  Future<void> restore(String id) async {
    try {
      await _api.restoreQuarantine(id);
      await refreshQuarantine();
    } catch (e) {
      error = 'Восстановление не удалось: $e';
      notifyListeners();
    }
  }

  Future<void> deleteQuarantined(String id) async {
    try {
      await _api.deleteQuarantine(id);
      await refreshQuarantine();
    } catch (e) {
      error = 'Удаление не удалось: $e';
      notifyListeners();
    }
  }
}
