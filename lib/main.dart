import 'package:flutter/material.dart';

import 'app.dart';
import 'src/bridge/api_provider.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(WardYouApp(api: createWardYouApi()));
}
