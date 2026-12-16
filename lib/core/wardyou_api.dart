import 'models.dart';

/// Presentation-facing contract. Both the real bridge adapter and the
/// offline demo implementation satisfy it.
abstract class WardYouApi {
  Future<EngineStatus> initEngine();

  Future<EngineStatus> getStatus();

  Future<void> quickScan(void Function(ScanEvent) onEvent);

  Future<void> selectiveScan(
      List<String> paths, void Function(ScanEvent) onEvent);

  Future<bool> cancelScan();

  Future<ScanSummary?> lastSummary();

  Future<List<Threat>> threats();

  Future<SystemAudit> audit();

  Future<QuarantineResult> quarantineFile(String path, String reason);

  Future<String> restoreQuarantine(String id);

  Future<void> deleteQuarantine(String id);

  Future<List<QuarantineEntry>> listQuarantine();

  Future<AllowRule> addAllowRule({
    required String sha256,
    required String path,
    required AllowReason reason,
    required String note,
  });

  Future<List<AllowRule>> listAllowRules();

  Future<void> removeAllowRule(String id);

  /// Безопасное удаление файла с проверкой SHA-256.
  Future<void> deleteDetectedFile({
    required String path,
    required String expectedSha256,
  });
}
