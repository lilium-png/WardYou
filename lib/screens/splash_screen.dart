import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

/// Анимированный приветственный экран WardYou.
///
/// Не использует ассеты и сторонние пакеты: щит, орбиты и сканирующая линия
/// рисуются на Canvas через CustomPainter, а выход — штатными
/// FadeTransition / Transform. Родитель решает, когда показать основной UI.
class SplashScreen extends StatefulWidget {
  const SplashScreen({
    super.key,
    required this.ready,
    required this.onCompleted,
  });

  /// true, когда WardYouService уже получил статус или ошибку инициализации.
  final bool ready;

  /// Вызывается после полного растворения сплеша.
  final VoidCallback onCompleted;

  @override
  State<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends State<SplashScreen>
    with TickerProviderStateMixin {
  /// Минимальная комфортная выдержка, чтобы анимация не мелькала.
  static const _minimumVisible = Duration(milliseconds: 1100);

  late final AnimationController _ambient = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 2400),
  )..repeat();

  late final AnimationController _exit = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 760),
  );

  late final Animation<double> _flash = Tween<double>(begin: 0, end: 1).animate(
    CurvedAnimation(
      parent: _exit,
      curve: const Interval(0.0, 0.42, curve: Curves.easeOutCubic),
    ),
  );

  late final Animation<double> _fadeOut =
      Tween<double>(begin: 1, end: 0).animate(
    CurvedAnimation(
      parent: _exit,
      curve: const Interval(0.40, 1.0, curve: Curves.easeInOut),
    ),
  );

  late final Animation<double> _lift = Tween<double>(begin: 0, end: 14)
      .animate(CurvedAnimation(parent: _exit, curve: Curves.easeOut));

  late final Animation<double> _scale =
      Tween<double>(begin: 1, end: 1.035).animate(
    CurvedAnimation(
      parent: _exit,
      curve: const Interval(0.40, 1.0, curve: Curves.easeOut),
    ),
  );

  final DateTime _shownAt = DateTime.now();
  Timer? _finishTimer;
  bool _finishing = false;

  @override
  void initState() {
    super.initState();
    if (widget.ready) {
      _scheduleFinish();
    }
  }

  @override
  void didUpdateWidget(covariant SplashScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.ready && !oldWidget.ready) {
      _scheduleFinish();
    }
  }

  void _scheduleFinish() {
    if (_finishing || _finishTimer != null) return;
    final remaining = _minimumVisible - DateTime.now().difference(_shownAt);
    _finishTimer = Timer(
      remaining > Duration.zero ? remaining : Duration.zero,
      _beginFinish,
    );
  }

  void _beginFinish() {
    if (!mounted || _finishing) return;
    setState(() => _finishing = true);
    _ambient.stop();
    _exit.forward().then((_) {
      if (mounted) {
        widget.onCompleted();
      }
    });
  }

  @override
  void dispose() {
    _finishTimer?.cancel();
    _ambient.dispose();
    _exit.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;

    return AnimatedBuilder(
      animation: Listenable.merge([_ambient, _exit]),
      builder: (context, _) {
        final ambient = _ambient.value;
        final flash = _flash.value;

        return FadeTransition(
          opacity: _fadeOut,
          child: Transform.translate(
            offset: Offset(0, -_lift.value),
            child: ScaleTransition(
              scale: _scale,
              child: ColoredBox(
                color: scheme.surface,
                child: Center(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      SizedBox(
                        width: 220,
                        height: 220,
                        child: CustomPaint(
                          painter: _WardYouMarkPainter(
                            progress: ambient,
                            flash: flash,
                            accent: scheme.primary,
                            container: scheme.primaryContainer,
                            outline: scheme.outlineVariant,
                            onSurface: scheme.onSurface,
                          ),
                        ),
                      ),
                      const SizedBox(height: 26),
                      Text(
                        'WardYou',
                        style: theme.textTheme.headlineMedium?.copyWith(
                          fontWeight: FontWeight.w800,
                          letterSpacing: 1.4,
                          color: scheme.onSurface,
                        ),
                      ),
                      const SizedBox(height: 10),
                      Text(
                        widget.ready
                            ? 'Локальное ядро готово'
                            : 'Инициализация локального ядра...',
                        style: theme.textTheme.bodyMedium?.copyWith(
                          color: scheme.onSurfaceVariant,
                        ),
                      ),
                      const SizedBox(height: 26),
                      _ProgressDots(progress: ambient, color: scheme.primary),
                    ],
                  ),
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _ProgressDots extends StatelessWidget {
  const _ProgressDots({required this.progress, required this.color});

  final double progress;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: List.generate(3, (index) {
        final phase = (progress * 3 + index) % 3;
        final active = phase < 1;
        final width = active ? 22.0 : 7.0;
        return AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOut,
          width: width,
          height: 7,
          margin: const EdgeInsets.symmetric(horizontal: 4),
          decoration: BoxDecoration(
            color: color.withValues(alpha: active ? 0.95 : 0.25),
            borderRadius: BorderRadius.circular(6),
          ),
        );
      }),
    );
  }
}

Path _shieldPath(Offset center, double radius) {
  final cx = center.dx;
  final cy = center.dy;
  final r = radius;
  return Path()
    ..moveTo(cx, cy - r)
    ..cubicTo(cx + r * 0.86, cy - r * 0.88, cx + r, cy - r * 0.34, cx + r,
        cy + r * 0.06)
    ..cubicTo(
        cx + r, cy + r * 0.55, cx + r * 0.56, cy + r * 0.9, cx, cy + r * 1.06)
    ..cubicTo(cx - r * 0.56, cy + r * 0.9, cx - r, cy + r * 0.55, cx - r,
        cy + r * 0.06)
    ..cubicTo(cx - r, cy - r * 0.34, cx - r * 0.86, cy - r * 0.88, cx, cy - r)
    ..close();
}

class _WardYouMarkPainter extends CustomPainter {
  const _WardYouMarkPainter({
    required this.progress,
    required this.flash,
    required this.accent,
    required this.container,
    required this.outline,
    required this.onSurface,
  });

  final double progress;
  final double flash;
  final Color accent;
  final Color container;
  final Color outline;
  final Color onSurface;

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final base = math.min(size.width, size.height) * 0.27;
    final pulse = 1 + 0.035 * math.sin(progress * math.pi * 2);
    final radius = base * pulse * (1 + 0.05 * flash);

    // Мягкое свечение вокруг щита; усиливается в момент фиксации.
    final glow = Paint()
      ..shader = RadialGradient(
        colors: [
          accent.withValues(alpha: 0.10 + 0.24 * flash),
          accent.withValues(alpha: 0),
        ],
      ).createShader(Rect.fromCircle(center: center, radius: radius * 2.1));
    canvas.drawCircle(center, radius * 2.1, glow);

    // Орбитальные дуги и бегущие точки.
    final rotation = progress * math.pi * 2;
    for (var i = 0; i < 3; i++) {
      final start = rotation + i * (math.pi * 2 / 3);
      final sweep = 0.85;
      final orbit = Rect.fromCircle(center: center, radius: radius * 1.42);

      canvas.drawArc(
        orbit,
        start,
        sweep,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.2
          ..strokeCap = StrokeCap.round
          ..color = accent.withValues(alpha: 0.22 + 0.55 * flash),
      );

      final dotAngle = start + sweep;
      final dot = center +
          Offset(math.cos(dotAngle), math.sin(dotAngle)) * (radius * 1.42);
      canvas.drawCircle(
        dot,
        3.2 + 1.4 * flash,
        Paint()..color = accent.withValues(alpha: 0.55 + 0.45 * flash),
      );
    }

    // Геометрический щит Material 3.
    final shield = _shieldPath(center, radius);
    final fill = Color.lerp(container, accent, flash * 0.85) ?? container;
    canvas.drawPath(
      shield,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            fill.withValues(alpha: 0.96),
            fill.withValues(alpha: 0.55),
          ],
        ).createShader(Rect.fromCircle(center: center, radius: radius)),
    );
    canvas.drawPath(
      shield,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.6
        ..color = accent.withValues(alpha: 0.72 + 0.28 * flash),
    );

    // Сканирующая линия внутри щита.
    canvas.save();
    canvas.clipPath(shield);
    final scanY = center.dy - radius + (progress % 1.0) * radius * 2;
    final scan = Paint()
      ..shader = LinearGradient(
        begin: const Alignment(-1, 0),
        end: const Alignment(1, 0),
        colors: [
          accent.withValues(alpha: 0),
          accent.withValues(alpha: 0.9),
          accent.withValues(alpha: 0),
        ],
      ).createShader(
          Rect.fromLTWH(center.dx - radius, scanY - 2, radius * 2, 4))
      ..strokeWidth = 3
      ..strokeCap = StrokeCap.round;
    canvas.drawLine(
      Offset(center.dx - radius, scanY),
      Offset(center.dx + radius, scanY),
      scan,
    );
    canvas.restore();

    // Внутренний контур — «сканер».
    canvas.drawPath(
      _shieldPath(center, radius * 0.58),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.6
        ..color = outline.withValues(alpha: 0.9),
    );

    final ticks = Paint()
      ..color = onSurface.withValues(alpha: 0.5)
      ..strokeWidth = 1.4
      ..strokeCap = StrokeCap.round;
    final d = radius * 0.26;
    canvas.drawLine(
      Offset(center.dx - d, center.dy),
      Offset(center.dx - d * 0.45, center.dy),
      ticks,
    );
    canvas.drawLine(
      Offset(center.dx + d * 0.45, center.dy),
      Offset(center.dx + d, center.dy),
      ticks,
    );
    canvas.drawLine(
      Offset(center.dx, center.dy - d),
      Offset(center.dx, center.dy - d * 0.45),
      ticks,
    );
    canvas.drawLine(
      Offset(center.dx, center.dy + d * 0.45),
      Offset(center.dx, center.dy + d),
      ticks,
    );
  }

  @override
  bool shouldRepaint(covariant _WardYouMarkPainter oldDelegate) {
    return oldDelegate.progress != progress || oldDelegate.flash != flash;
  }
}
