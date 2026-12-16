import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../core/models.dart';
import '../core/wardyou_service.dart';
import '../widgets/common.dart';

class RulesView extends StatelessWidget {
  const RulesView({super.key});

  @override
  Widget build(BuildContext context) {
    final service = context.watch<WardYouService>();
    final scheme = Theme.of(context).colorScheme;
    final rules = service.allowRules;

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
                    icon: Icons.rule_outlined,
                    value: '${rules.length}',
                    label: 'Активных правил',
                  ),
                ),
                SizedBox(
                  width: 180,
                  child: StatTile(
                    icon: Icons.fingerprint,
                    value:
                        '${rules.where((r) => r.scope == AllowScope.hash).length}',
                    label: 'По хешу',
                    color: scheme.tertiary,
                  ),
                ),
                SizedBox(
                  width: 180,
                  child: StatTile(
                    icon: Icons.folder_open_outlined,
                    value:
                        '${rules.where((r) => r.scope == AllowScope.path).length}',
                    label: 'По пути',
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            SectionCard(
              title: 'Правила разрешений',
              icon: Icons.rule_outlined,
              subtitle:
                  'Одобренные, ложные детекты и разрешённые пути хранятся только локально',
              trailing: IconButton(
                tooltip: 'Обновить',
                onPressed: service.refreshAllowRules,
                icon: const Icon(Icons.refresh),
              ),
              child: rules.isEmpty
                  ? const EmptyState(
                      icon: Icons.rule_outlined,
                      title: 'Правил пока нет',
                      subtitle:
                          'Используйте меню действий на карточке найденной угрозы',
                    )
                  : Column(
                      children: [
                        for (final rule in rules)
                          _RuleTile(rule: rule, service: service),
                      ],
                    ),
            ),
            const SizedBox(height: 16),
            Text(
              'Правило по хешу действует на файл с этим SHA-256 в любом месте. '
              'Правило по пути действует на конкретный файл. Сканер учитывает '
              'правила при каждом запуске и показывает количество подавленных '
              'срабатываний в сводке.',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: scheme.onSurfaceVariant,
                  ),
            ),
          ],
        ),
      ),
    );
  }
}

class _RuleTile extends StatelessWidget {
  const _RuleTile({required this.rule, required this.service});

  final AllowRule rule;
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
          Icon(
            rule.scope == AllowScope.hash
                ? Icons.fingerprint
                : Icons.folder_open_outlined,
            color: scheme.primary,
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  rule.fileName.isNotEmpty ? rule.fileName : 'Правило по хешу',
                  style: Theme.of(context)
                      .textTheme
                      .titleSmall
                      ?.copyWith(fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 4),
                Text(
                  '${rule.reason.label} · ${formatTime(rule.createdAt)}',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 4),
                Text(
                  rule.scope == AllowScope.hash ? rule.sha256 : rule.path,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Consolas',
                    fontSize: 11,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
                if (rule.note.isNotEmpty)
                  Text(
                    rule.note,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
              ],
            ),
          ),
          IconButton(
            tooltip: 'Удалить правило',
            onPressed: () => service.removeAllowRule(rule.id),
            icon: const Icon(Icons.delete_outline),
          ),
        ],
      ),
    );
  }
}
