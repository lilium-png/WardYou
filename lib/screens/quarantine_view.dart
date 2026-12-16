import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../core/models.dart';
import '../core/wardyou_service.dart';
import '../widgets/common.dart';

class QuarantineView extends StatelessWidget {
  const QuarantineView({super.key});

  @override
  Widget build(BuildContext context) {
    final service = context.watch<WardYouService>();
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final entries = service.quarantine;

    return Scrollbar(
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(28, 4, 28, 32),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 12,
              runSpacing: 12,
              children: [
                SizedBox(
                  width: 180,
                  child: StatTile(
                    icon: Icons.lock_outlined,
                    value: '${entries.length}',
                    label: 'В карантине',
                  ),
                ),
                SizedBox(
                  width: 180,
                  child: StatTile(
                    icon: Icons.enhanced_encryption_outlined,
                    value: 'AES-256',
                    label: 'Шифрование',
                    color: scheme.tertiary,
                  ),
                ),
                SizedBox(
                  width: 180,
                  child: StatTile(
                    icon: Icons.storage_outlined,
                    value: formatBytes(
                      entries.fold<int>(0, (sum, e) => sum + e.size),
                    ),
                    label: 'Занято',
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            SectionCard(
              title: 'Локальный карантин',
              icon: Icons.lock_outlined,
              subtitle:
                  'Файлы зашифрованы и хранятся только на этом компьютере',
              trailing: IconButton(
                tooltip: 'Обновить',
                onPressed: service.refreshQuarantine,
                icon: const Icon(Icons.refresh),
              ),
              child: entries.isEmpty
                  ? const EmptyState(
                      icon: Icons.lock_open_outlined,
                      title: 'Карантин пуст',
                      subtitle:
                          'Помечайте найденные файлы кнопкой замка на вкладке «Обзор»',
                    )
                  : Column(
                      children: [
                        for (final entry in entries)
                          _QuarantineTile(entry: entry, service: service),
                      ],
                    ),
            ),
            const SizedBox(height: 16),
            Text(
              'Восстановление проверяет SHA-256 расшифрованных данных и отказывается '
              'перезаписывать существующий файл.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _QuarantineTile extends StatelessWidget {
  const _QuarantineTile({required this.entry, required this.service});

  final QuarantineEntry entry;
  final WardYouService service;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(18),
      ),
      child: Row(
        children: [
          Icon(Icons.lock_outlined, color: scheme.primary),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  entry.fileName,
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 4),
                Text(
                  entry.originalPath,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    fontFamily: 'Consolas',
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  '${formatBytes(entry.size)} · ${formatTime(entry.quarantinedAt)} · ${entry.reason}',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
          ),
          const SizedBox(width: 10),
          OutlinedButton.icon(
            onPressed: () => service.restore(entry.id),
            icon: const Icon(Icons.restore_from_trash_outlined),
            label: const Text('Восстановить'),
          ),
          const SizedBox(width: 8),
          IconButton.filledTonal(
            tooltip: 'Удалить без восстановления',
            onPressed: () => service.deleteQuarantined(entry.id),
            icon: const Icon(Icons.delete_outline),
          ),
        ],
      ),
    );
  }
}
