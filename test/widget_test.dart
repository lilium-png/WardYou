import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:wardyou/app.dart';
import 'package:wardyou/core/models.dart';
import 'package:wardyou/core/wardyou_api.dart';
import 'package:wardyou/screens/home_screen.dart';
import 'package:wardyou/screens/splash_screen.dart';
import 'package:wardyou/widgets/common.dart';

class _InstantApi implements WardYouApi {
  @override
  Future<EngineStatus> initEngine() async => _status();

  @override
  Future<EngineStatus> getStatus() async => _status();

  EngineStatus _status() => const EngineStatus(
        version: 'test',
        initialized: true,
        databaseReady: true,
        signaturesCount: 9,
        quarantineDir: 'C:\\WardYou\\quarantine',
        keyReady: true,
        scanInProgress: false,
        lastScanAt: null,
      );

  @override
  Future<void> quickScan(void Function(ScanEvent) onEvent) async {}

  @override
  Future<void> selectiveScan(
    List<String> paths,
    void Function(ScanEvent) onEvent,
  ) async {}

  @override
  Future<bool> cancelScan() async => false;

  @override
  Future<ScanSummary?> lastSummary() async => null;

  @override
  Future<List<Threat>> threats() async => const [];

  @override
  Future<SystemAudit> audit() async => const SystemAudit(
        collectedAt: '2026-01-01T00:00:00Z',
        processes: [],
        autostart: [],
        unusualProcesses: 0,
        suspiciousAutostart: 0,
        note: 'test',
      );

  @override
  Future<QuarantineResult> quarantineFile(String path, String reason) async =>
      throw UnimplementedError();

  @override
  Future<String> restoreQuarantine(String id) async => id;

  @override
  Future<void> deleteQuarantine(String id) async {}

  @override
  Future<List<QuarantineEntry>> listQuarantine() async => const [];

  @override
  Future<AllowRule> addAllowRule({
    required String sha256,
    required String path,
    required AllowReason reason,
    required String note,
  }) async =>
      const AllowRule(
        id: 'test-rule',
        scope: AllowScope.hash,
        reason: AllowReason.approvedOnDevice,
        sha256: '',
        path: '',
        fileName: '',
        note: '',
        createdAt: '2026-01-01T00:00:00Z',
      );

  @override
  Future<List<AllowRule>> listAllowRules() async => const [];

  @override
  Future<void> removeAllowRule(String id) async {}

  @override
  Future<void> deleteDetectedFile({
    required String path,
    required String expectedSha256,
  }) async {}
}

class _ThreatApi extends _InstantApi {
  final threat = const Threat(
    id: 'test-threat',
    path: r'C:\Users\User\Downloads\sample.exe',
    kind: ThreatKind.suspiciousSignature,
    severity: Severity.high,
    sha256: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
    entropy: 7.9,
    size: 1024,
    reason: 'Тестовое срабатывание',
    detectedAt: '2026-01-01T00:00:00Z',
  );

  final rules = <AllowRule>[];
  var deleted = false;

  @override
  Future<ScanSummary?> lastSummary() async => ScanSummary(
        startedAt: '2026-01-01T00:00:00Z',
        finishedAt: '2026-01-01T00:00:00Z',
        filesScanned: 1,
        bytesScanned: 1024,
        errors: 0,
        suppressed: 0,
        cancelled: false,
        threats: [threat],
      );

  @override
  Future<AllowRule> addAllowRule({
    required String sha256,
    required String path,
    required AllowReason reason,
    required String note,
  }) async {
    final rule = AllowRule(
      id: 'rule-${rules.length}',
      scope: AllowScope.hash,
      reason: reason,
      sha256: sha256,
      path: path,
      fileName: 'sample.exe',
      note: note,
      createdAt: '2026-01-01T00:00:00Z',
    );
    rules.add(rule);
    return rule;
  }

  @override
  Future<List<AllowRule>> listAllowRules() async => List.unmodifiable(rules);

  @override
  Future<void> deleteDetectedFile({
    required String path,
    required String expectedSha256,
  }) async {
    deleted = true;
  }
}

void main() {
  testWidgets('WardYou shell renders and exposes all MVP sections',
      (tester) async {
    await tester.pumpWidget(WardYouApp(api: _InstantApi()));
    await tester.pumpAndSettle();

    expect(find.text('WardYou'), findsWidgets);
    expect(find.text('Обзор'), findsOneWidget);
    expect(find.text('Аудит'), findsOneWidget);
    expect(find.text('Карантин'), findsOneWidget);
    expect(find.text('Быстрое сканирование'), findsOneWidget);
  });

  testWidgets('animated splash hands over to the main screen', (tester) async {
    await tester.pumpWidget(WardYouApp(api: _InstantApi()));
    await tester.pump();

    // Сплеш начинает exit-анимацию не раньше минимальной выдержки.
    expect(find.byType(SplashScreen), findsOneWidget);

    await tester.pump(const Duration(milliseconds: 1200));
    await tester.pump(const Duration(milliseconds: 800));
    await tester.pump();

    expect(find.byType(SplashScreen), findsNothing);
    expect(find.byType(HomeScreen), findsOneWidget);
  });

  testWidgets('threat menu creates local allow rules', (tester) async {
    final api = _ThreatApi();
    await tester.pumpWidget(WardYouApp(api: api));
    await tester.pumpAndSettle();

    expect(find.byType(ThreatTile), findsOneWidget);

    await tester.ensureVisible(find.byIcon(Icons.more_vert));
    await tester.pump();
    await tester.tap(find.byIcon(Icons.more_vert));
    await tester.pumpAndSettle();

    expect(find.text('Одобрить на устройстве'), findsOneWidget);
    expect(find.text('Ложный детект'), findsOneWidget);
    expect(find.text('Разрешить'), findsOneWidget);
    expect(find.text('Удалить'), findsOneWidget);

    await tester.tap(find.text('Одобрить на устройстве'));
    await tester.pumpAndSettle();

    expect(api.rules.length, 1);
    expect(api.rules.single.reason, AllowReason.approvedOnDevice);
    expect(find.byType(ThreatTile), findsNothing);
  });

  testWidgets('delete asks for confirmation before touching disk',
      (tester) async {
    final api = _ThreatApi();
    await tester.pumpWidget(WardYouApp(api: api));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.byIcon(Icons.more_vert));
    await tester.pump();
    await tester.tap(find.byIcon(Icons.more_vert));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Удалить'));
    await tester.pumpAndSettle();

    expect(find.text('Удалить файл?'), findsOneWidget);
    await tester.tap(find.text('Отмена'));
    await tester.pumpAndSettle();

    expect(api.deleted, isFalse);
  });
}
