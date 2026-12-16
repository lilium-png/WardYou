import 'dart:io';

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../core/models.dart';
import '../core/wardyou_service.dart';
import '../widgets/common.dart';

class OverviewView extends StatefulWidget {
  const OverviewView({super.key});

  @override
  State<OverviewView> createState() => _OverviewViewState();
}

class _OverviewViewState extends State<OverviewView> {
  final TextEditingController _customPath = TextEditingController();
  final Set<String> _folders = {'Downloads', 'Desktop'};

  String get _home =>
      Platform.environment['USERPROFILE'] ?? Platform.environment['HOME'] ?? '';

  List<String> get _paths {
    final paths = _folders.map((f) => '$homePath\\$f').toList();
    final extra = _customPath.text.trim();
    if (extra.isNotEmpty) {
      paths.addAll(
        extra.split(',').map((p) => p.trim()).where((p) => p.isNotEmpty),
      );
    }
    return paths;
  }

  String get homePath => _home;

  @override
  void dispose() {
    _customPath.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final service = context.watch<WardYouService>();
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final status = service.status;

    return Scrollbar(
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(28, 4, 28, 32),
        child: LayoutBuilder(
          builder: (context, constraints) {
            final wide = constraints.maxWidth > 1080;
            final left = Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SectionCard(
                  title: 'Состояние движка',
                  icon: Icons.monitor_heart_outlined,
                  subtitle: 'Вся обработка выполняется локально',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Wrap(
                        spacing: 10,
                        runSpacing: 10,
                        children: [
                          SizedBox(
                            width: 130,
                            child: StatTile(
                              icon: Icons.verified_user_outlined,
                              value: status?.initialized == true ? 'OK' : '—',
                              label: 'Движок',
                              color: scheme.tertiary,
                            ),
                          ),
                          SizedBox(
                            width: 130,
                            child: StatTile(
                              icon: Icons.fingerprint,
                              value: '${status?.signaturesCount ?? 0}',
                              label: 'Сигнатур',
                            ),
                          ),
                          SizedBox(
                            width: 130,
                            child: StatTile(
                              icon: Icons.shield_outlined,
                              value: '${service.threatCount}',
                              label: 'Находок',
                              color: service.threatCount > 0
                                  ? scheme.error
                                  : scheme.primary,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 16),
                      _InfoRow(
                        icon: Icons.key_outlined,
                        label: 'Ключ карантина',
                        value: status?.keyReady == true
                            ? 'создан локально'
                            : 'не готов',
                      ),
                      _InfoRow(
                        icon: Icons.folder_outlined,
                        label: 'Папка карантина',
                        value: status?.quarantineDir ?? '—',
                      ),
                      _InfoRow(
                        icon: Icons.schedule,
                        label: 'Версия ядра',
                        value: status?.version ?? '—',
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 18),
                SectionCard(
                  title: 'Сканирование',
                  icon: Icons.radar,
                  subtitle: 'Быстрое — пользовательские папки и Temp',
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      FilledButton.icon(
                        onPressed:
                            service.isScanning ? null : service.startQuickScan,
                        icon: const Icon(Icons.bolt),
                        label: const Text('Быстрое сканирование'),
                      ),
                      const SizedBox(height: 16),
                      Text(
                        'Выборочное сканирование',
                        style: theme.textTheme.labelLarge?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        children: ['Downloads', 'Desktop', 'Documents', 'Temp']
                            .map((folder) {
                          final selected = _folders.contains(folder);
                          return FilterChip(
                            label: Text(folder),
                            selected: selected,
                            onSelected: service.isScanning
                                ? null
                                : (value) => setState(() {
                                      if (value) {
                                        _folders.add(folder);
                                      } else {
                                        _folders.remove(folder);
                                      }
                                    }),
                          );
                        }).toList(),
                      ),
                      const SizedBox(height: 12),
                      TextField(
                        controller: _customPath,
                        enabled: !service.isScanning,
                        decoration: const InputDecoration(
                          hintText: 'Дополнительные пути через запятую',
                          prefixIcon: Icon(Icons.folder_open_outlined),
                        ),
                      ),
                      const SizedBox(height: 12),
                      OutlinedButton.icon(
                        onPressed: service.isScanning
                            ? null
                            : () => service.startSelectiveScan(_paths),
                        icon: const Icon(Icons.travel_explore),
                        label: const Text('Сканировать выбранные'),
                      ),
                      if (service.isScanning) ...[
                        const SizedBox(height: 18),
                        ScanProgressCard(
                          phase: service.phase,
                          event: service.lastEvent,
                          onCancel: service.cancel,
                        ),
                      ],
                    ],
                  ),
                ),
              ],
            );

            final right = Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SectionCard(
                  title: 'Обнаруженные угрозы',
                  icon: Icons.gpp_bad_outlined,
                  subtitle: service.lastSummary == null
                      ? 'Результаты появятся после сканирования'
                      : '${service.lastSummary!.filesScanned} файлов · '
                          '${formatBytes(service.lastSummary!.bytesScanned)} · '
                          '${service.lastSummary!.suppressed} подавлено · '
                          '${service.lastSummary!.errors} пропущено',
                  trailing: service.threats.isEmpty
                      ? null
                      : Chip(
                          label: Text('${service.threats.length}'),
                          avatar:
                              const Icon(Icons.warning_amber_rounded, size: 16),
                        ),
                  child: service.threats.isEmpty
                      ? const EmptyState(
                          icon: Icons.verified_user_outlined,
                          title: 'Угроз не обнаружено',
                          subtitle:
                              'Запустите сканирование или проверьте другую папку',
                        )
                      : Column(
                          children: [
                            for (final threat in service.threats)
                              ThreatTile(
                                threat: threat,
                                busy: service.busy,
                                onQuarantine: () =>
                                    _quarantine(context, service, threat),
                                onApprove: () => _approve(
                                  context,
                                  service,
                                  threat,
                                  'Одобрено на этом устройстве',
                                  service.approveOnDevice,
                                ),
                                onFalsePositive: () => _approve(
                                  context,
                                  service,
                                  threat,
                                  'Отмечено как ложный детект',
                                  service.markFalsePositive,
                                ),
                                onAllow: () => _approve(
                                  context,
                                  service,
                                  threat,
                                  'Путь разрешён',
                                  service.allowPath,
                                ),
                                onDelete: () =>
                                    _delete(context, service, threat),
                              ),
                          ],
                        ),
                ),
              ],
            );

            if (wide) {
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  SizedBox(width: 420, child: left),
                  const SizedBox(width: 18),
                  Expanded(child: right),
                ],
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [left, const SizedBox(height: 18), right],
            );
          },
        ),
      ),
    );
  }

  Future<void> _quarantine(
    BuildContext context,
    WardYouService service,
    Threat threat,
  ) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      final result = await service.quarantineThreat(threat);
      messenger.showSnackBar(
        SnackBar(content: Text(result.message)),
      );
    } catch (_) {
      messenger.showSnackBar(
        const SnackBar(content: Text('Не удалось переместить файл в карантин')),
      );
    }
  }

  Future<void> _approve(
    BuildContext context,
    WardYouService service,
    Threat threat,
    String successMessage,
    Future<void> Function(Threat) action,
  ) async {
    final messenger = ScaffoldMessenger.of(context);
    try {
      await action(threat);
      messenger.showSnackBar(SnackBar(content: Text(successMessage)));
    } catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text('Не удалось сохранить правило: $e')),
      );
    }
  }

  Future<void> _delete(
    BuildContext context,
    WardYouService service,
    Threat threat,
  ) async {
    final scheme = Theme.of(context).colorScheme;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Удалить файл?'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Файл будет безвозвратно удалён с диска. Перед удалением '
              'проверяется SHA-256, чтобы не удалить изменившийся файл.',
            ),
            const SizedBox(height: 12),
            Text(
              threat.path,
              style: TextStyle(
                fontFamily: 'Consolas',
                fontSize: 11,
                color: scheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: const Text('Отмена'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: scheme.error),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: const Text('Удалить'),
          ),
        ],
      ),
    );
    if (confirmed != true || !context.mounted) return;

    final messenger = ScaffoldMessenger.of(context);
    try {
      await service.deleteDetected(threat);
      messenger.showSnackBar(
        const SnackBar(content: Text('Файл удалён с диска')),
      );
    } catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text('Не удалось удалить файл: $e')),
      );
    }
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow(
      {required this.icon, required this.label, required this.value});

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        children: [
          Icon(icon, size: 16, color: theme.colorScheme.onSurfaceVariant),
          const SizedBox(width: 10),
          Text(label, style: theme.textTheme.bodySmall),
          const Spacer(),
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 190),
            child: Text(
              value,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.end,
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'Consolas',
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
