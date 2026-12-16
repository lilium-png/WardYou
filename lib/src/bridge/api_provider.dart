import '../../core/wardyou_api.dart';
import 'demo_api.dart';
import 'real_api.dart';

/// Точка подключения движка.
///
/// По умолчанию приложение запускается с демо-данными, чтобы UI можно было
/// открыть сразу. После `flutter_rust_bridge_codegen generate` запустите:
///
///   flutter run -d windows --dart-define=wardyou.native=true
///
/// и весь UI начнёт работать с реальным Rust-ядром через FRB v2.
WardYouApi createWardYouApi() {
  const native = bool.fromEnvironment('wardyou.native', defaultValue: false);
  return native ? const RealWardYouApi() : DemoWardYouApi();
}
