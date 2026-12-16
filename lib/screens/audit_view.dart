import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../core/models.dart';
import '../core/wardyou_service.dart';
import '../widgets/common.dart';

class AuditView extends StatefulWidget {
  const AuditView({super.key});

  @override
  State<AuditView> createState() => _AuditViewState();
}

class _AuditViewState extends State<AuditView>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs = TabController(length: 2, vsync: this);
  final TextEditingController _search = TextEditingController();
  String _query = '';

  @override
  void initState() {
    super.initState();
    _search
        .addListener(() => setState(() => _query = _search.text.toLowerCase()));
  }

  @override
  void dispose() {
    _tabs.dispose();
    _search.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final service = context.watch<WardYouService>();
    final audit = service.audit;
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    final processes = (audit?.processes ?? const <ProcessInfo>[])
        .where((p) =>
            _query.isEmpty ||
            p.name.toLowerCase().contains(_query) ||
            p.executablePath.toLowerCase().contains(_query))
        .toList();
    final autostart = (audit?.autostart ?? const <AutostartEntry>[])
        .where((e) =>
            _query.isEmpty ||
            e.name.toLowerCase().contains(_query) ||
            e.command.toLowerCase().contains(_query))
        .toList();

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
                  width: 170,
                  child: StatTile(
                    icon: Icons.memory,
                    value: '${audit?.processes.length ?? 0}',
                    label: 'Процессов',
                  ),
                ),
                SizedBox(
                  width: 170,
                  child: StatTile(
                    icon: Icons.location_disabled_outlined,
                    value: '${audit?.unusualProcesses ?? 0}',
                    label: 'Необычных путей',
                    color: scheme.error,
                  ),
                ),
                SizedBox(
                  width: 170,
                  child: StatTile(
                    icon: Icons.launch_outlined,
                    value: '${audit?.autostart.length ?? 0}',
                    label: 'Автозагрузка',
                  ),
                ),
                SizedBox(
                  width: 170,
                  child: StatTile(
                    icon: Icons.warning_amber_outlined,
                    value: '${audit?.suspiciousAutostart ?? 0}',
                    label: 'Подозрительных',
                    color: scheme.error,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            SectionCard(
              title: 'Аудит системы',
              icon: Icons.fact_check_outlined,
              subtitle: audit?.note ?? 'Сбор данных…',
              trailing: IconButton(
                tooltip: 'Обновить',
                onPressed: service.refreshAudit,
                icon: const Icon(Icons.refresh),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: _search,
                    decoration: const InputDecoration(
                      hintText: 'Поиск по имени, пути или команде',
                      prefixIcon: Icon(Icons.search),
                    ),
                  ),
                  const SizedBox(height: 14),
                  TabBar(
                    controller: _tabs,
                    tabs: const [
                      Tab(text: 'Процессы'),
                      Tab(text: 'Автозагрузка'),
                    ],
                  ),
                  const SizedBox(height: 12),
                  SizedBox(
                    height: 520,
                    child: TabBarView(
                      controller: _tabs,
                      children: [
                        _ProcessList(processes: processes),
                        _AutostartList(entries: autostart),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ProcessList extends StatelessWidget {
  const _ProcessList({required this.processes});

  final List<ProcessInfo> processes;

  @override
  Widget build(BuildContext context) {
    if (processes.isEmpty) {
      return const EmptyState(
        icon: Icons.search_off,
        title: 'Процессы не найдены',
        subtitle: 'Измените запрос или обновите аудит',
      );
    }
    return ListView.builder(
      itemCount: processes.length,
      itemBuilder: (context, index) {
        final p = processes[index];
        final scheme = Theme.of(context).colorScheme;
        return Card(
          color: scheme.surfaceContainerLow,
          margin: const EdgeInsets.only(bottom: 8),
          child: ListTile(
            leading: CircleAvatar(
              backgroundColor: p.unusualLocation
                  ? scheme.errorContainer
                  : scheme.secondaryContainer,
              child: Icon(
                p.unusualLocation ? Icons.gpp_bad_outlined : Icons.memory,
                color: p.unusualLocation
                    ? scheme.onErrorContainer
                    : scheme.onSecondaryContainer,
                size: 20,
              ),
            ),
            title: Text('${p.name}  ·  PID ${p.pid}'),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  p.executablePath.isEmpty
                      ? 'Путь недоступен'
                      : p.executablePath,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontFamily: 'Consolas', fontSize: 11),
                ),
                if (p.unusualLocation)
                  Text(
                    p.reason,
                    style: TextStyle(color: scheme.error, fontSize: 11),
                  ),
              ],
            ),
            trailing: Text(
              formatBytes(p.memoryBytes),
              style: Theme.of(context).textTheme.labelSmall,
            ),
          ),
        );
      },
    );
  }
}

class _AutostartList extends StatelessWidget {
  const _AutostartList({required this.entries});

  final List<AutostartEntry> entries;

  @override
  Widget build(BuildContext context) {
    if (entries.isEmpty) {
      return const EmptyState(
        icon: Icons.launch_outlined,
        title: 'Записей автозагрузки нет',
        subtitle: 'Проверьте, что приложение запущено на Windows',
      );
    }
    final scheme = Theme.of(context).colorScheme;
    return ListView.builder(
      itemCount: entries.length,
      itemBuilder: (context, index) {
        final e = entries[index];
        return Card(
          color: scheme.surfaceContainerLow,
          margin: const EdgeInsets.only(bottom: 8),
          child: ListTile(
            leading: Icon(
              e.suspicious
                  ? Icons.warning_amber_rounded
                  : Icons.launch_outlined,
              color: e.suspicious ? scheme.error : scheme.primary,
            ),
            title: Text('${e.name}  ·  ${e.hive}\\${e.key}'),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  e.command,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontFamily: 'Consolas', fontSize: 11),
                ),
                if (e.suspicious)
                  Text(e.reason,
                      style: TextStyle(color: scheme.error, fontSize: 11)),
              ],
            ),
          ),
        );
      },
    );
  }
}
