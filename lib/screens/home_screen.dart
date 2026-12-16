import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../core/models.dart';
import '../core/wardyou_service.dart';
import 'audit_view.dart';
import 'overview_view.dart';
import 'quarantine_view.dart';
import 'rules_view.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  int _index = 0;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final service = context.watch<WardYouService>();

    return Row(
      children: [
        SafeArea(
          child: NavigationRail(
            selectedIndex: _index,
            onDestinationSelected: (index) => setState(() => _index = index),
            leading: Padding(
              padding: const EdgeInsets.only(top: 18, bottom: 12),
              child: Icon(Icons.shield, color: scheme.primary, size: 30),
            ),
            destinations: const [
              NavigationRailDestination(
                icon: Icon(Icons.space_dashboard_outlined),
                selectedIcon: Icon(Icons.space_dashboard),
                label: Text('Обзор'),
              ),
              NavigationRailDestination(
                icon: Icon(Icons.monitor_heart_outlined),
                selectedIcon: Icon(Icons.monitor_heart),
                label: Text('Аудит'),
              ),
              NavigationRailDestination(
                icon: Icon(Icons.lock_outlined),
                selectedIcon: Icon(Icons.lock),
                label: Text('Карантин'),
              ),
              NavigationRailDestination(
                icon: Icon(Icons.rule_outlined),
                selectedIcon: Icon(Icons.rule),
                label: Text('Правила'),
              ),
            ],
          ),
        ),
        VerticalDivider(width: 1, color: scheme.outlineVariant),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _Header(service: service),
              if (service.error != null)
                MaterialBanner(
                  backgroundColor: scheme.errorContainer,
                  leading:
                      Icon(Icons.error_outline, color: scheme.onErrorContainer),
                  content: Text(
                    service.error!,
                    style: TextStyle(color: scheme.onErrorContainer),
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => service.refreshAll(),
                      child: Text('Повторить',
                          style: TextStyle(color: scheme.onErrorContainer)),
                    ),
                  ],
                ),
              Expanded(
                child: IndexedStack(
                  index: _index,
                  children: const [
                    OverviewView(),
                    AuditView(),
                    QuarantineView(),
                    RulesView(),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _Header extends StatelessWidget {
  const _Header({required this.service});

  final WardYouService service;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final status = service.status;
    final dot = service.isScanning
        ? scheme.primary
        : service.threatCount > 0
            ? scheme.error
            : scheme.tertiary;

    return Container(
      padding: const EdgeInsets.fromLTRB(28, 22, 28, 16),
      child: Row(
        children: [
          Text(
            'WardYou',
            style: theme.textTheme.headlineSmall
                ?.copyWith(fontWeight: FontWeight.w800),
          ),
          const SizedBox(width: 12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            decoration: BoxDecoration(
              color: scheme.surfaceContainerHigh,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.wifi_off, size: 14, color: scheme.tertiary),
                const SizedBox(width: 6),
                Text('Только локально', style: theme.textTheme.labelSmall),
              ],
            ),
          ),
          const Spacer(),
          Flexible(
            child: Text(
              service.isScanning
                  ? ScanPhase.hashing.label
                  : 'Последнее сканирование: ${formatTime(status?.lastScanAt)}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.end,
              style: theme.textTheme.bodySmall?.copyWith(
                color: scheme.onSurfaceVariant,
              ),
            ),
          ),
          const SizedBox(width: 14),
          Container(
            width: 12,
            height: 12,
            decoration: BoxDecoration(color: dot, shape: BoxShape.circle),
          ),
        ],
      ),
    );
  }
}
