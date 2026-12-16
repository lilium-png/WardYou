import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:provider/provider.dart';

import 'core/wardyou_api.dart';
import 'core/wardyou_service.dart';
import 'screens/home_screen.dart';
import 'screens/splash_screen.dart';
import 'theme/app_theme.dart';

class WardYouApp extends StatelessWidget {
  const WardYouApp({super.key, required this.api});

  final WardYouApi api;

  @override
  Widget build(BuildContext context) {
    return ChangeNotifierProvider(
      create: (_) => WardYouService(api),
      child: MaterialApp(
        title: 'WardYou',
        debugShowCheckedModeBanner: false,
        theme: AppTheme.dark(),
        darkTheme: AppTheme.dark(),
        themeMode: ThemeMode.dark,
        locale: const Locale('ru'),
        localizationsDelegates: const [
          GlobalMaterialLocalizations.delegate,
          GlobalWidgetsLocalizations.delegate,
          GlobalCupertinoLocalizations.delegate,
        ],
        supportedLocales: const [Locale('ru'), Locale('en')],
        home: const _Bootstrap(),
      ),
    );
  }
}

class _Bootstrap extends StatefulWidget {
  const _Bootstrap();

  @override
  State<_Bootstrap> createState() => _BootstrapState();
}

class _BootstrapState extends State<_Bootstrap>
    with SingleTickerProviderStateMixin {
  /// Плавное появление основного интерфейса под сплешем.
  late final AnimationController _homeFade = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 900),
  );

  bool _homeFadeStarted = false;
  bool _splashFinished = false;

  @override
  void initState() {
    super.initState();
    // Deferred until after the first frame so notifyListeners() is safe.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      context.read<WardYouService>().initialize();
    });
  }

  @override
  void dispose() {
    _homeFade.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final service = context.watch<WardYouService>();
    // Ошибка инициализации тоже считается готовностью: сплеш не должен
    // блокировать UI, пользователь увидит баннер с ошибкой на главном экране.
    final ready = service.status != null || service.error != null;

    if (ready && !_homeFadeStarted) {
      _homeFadeStarted = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _homeFade.forward();
      });
    }

    return Scaffold(
      body: Stack(
        fit: StackFit.expand,
        children: [
          if (ready)
            FadeTransition(
              opacity: _homeFade,
              child: const HomeScreen(),
            ),
          if (!_splashFinished)
            SplashScreen(
              ready: ready,
              onCompleted: () {
                if (!mounted) return;
                setState(() => _splashFinished = true);
              },
            ),
        ],
      ),
    );
  }
}
