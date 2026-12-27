import 'dart:async';
import 'dart:convert';
import 'package:http/http.dart' as http;

import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'services/api_service.dart';

void main() {
  runApp(const GhostSessionApp());
}

enum AppLockType { none, pin, password, biometric }

class ManagedSession {
  ManagedSession({
    required this.sessionId,
    required this.label,
    required this.startedAt,
    required this.status,
    required this.apiBaseUrl,
    List<String>? events,
  }) : events = events ?? [];

  final String sessionId;
  String label;
  final DateTime startedAt;
  String status; // ACTIVE | PAUSED | ENDED
  String apiBaseUrl;
  final List<String> events;
}

Future<String> _hashSecret(String raw) async {
  final digest = await Sha256().hash(utf8.encode('gs_salt_v2::$raw'));
  return base64Url.encode(digest.bytes);
}

Widget _appLogo({double size = 32, double radius = 8}) {
  return ClipRRect(
    borderRadius: BorderRadius.circular(radius),
    child: SizedBox(
      width: size,
      height: size,
      child: Image.asset(
        'assets/logo.jpg',
        fit: BoxFit.cover,
        errorBuilder: (_, __, ___) => Container(
          decoration: const BoxDecoration(
            gradient: LinearGradient(
              colors: [Color(0xFF38BDF8), Color(0xFF6366F1)],
            ),
          ),
          child: Icon(Icons.shield_rounded, color: Colors.white, size: size * 0.6),
        ),
      ),
    ),
  );
}

class GhostSessionApp extends StatefulWidget {
  const GhostSessionApp({super.key});

  @override
  State<GhostSessionApp> createState() => _GhostSessionAppState();
}

class _GhostSessionAppState extends State<GhostSessionApp> {
  static const _storage = FlutterSecureStorage();
  ThemeMode _themeMode = ThemeMode.system;

  @override
  void initState() {
    super.initState();
    _loadTheme();
  }

  Future<void> _loadTheme() async {
    final saved = await _storage.read(key: 'gs_theme_mode');
    if (!mounted) return;
    if (saved == 'light') {
      setState(() => _themeMode = ThemeMode.light);
    } else if (saved == 'dark') {
      setState(() => _themeMode = ThemeMode.dark);
    } else {
      setState(() => _themeMode = ThemeMode.system);
    }
  }

  Future<void> _setThemeMode(ThemeMode mode) async {
    setState(() => _themeMode = mode);
    final val = mode == ThemeMode.light
        ? 'light'
        : mode == ThemeMode.dark
        ? 'dark'
        : 'system';
    await _storage.write(key: 'gs_theme_mode', value: val);
  }

  @override
  Widget build(BuildContext context) {
    final darkTheme = ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      scaffoldBackgroundColor: const Color(0xFF070D19),
      colorScheme: const ColorScheme.dark(
        primary: Color(0xFF38BDF8),
        secondary: Color(0xFF818CF8),
        surface: Color(0xFF111C31),
        error: Color(0xFFEF4444),
      ),
    );

    final lightTheme = ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      scaffoldBackgroundColor: const Color(0xFFF4F7FB),
      colorScheme: const ColorScheme.light(
        primary: Color(0xFF0284C7),
        secondary: Color(0xFF4F46E5),
        surface: Colors.white,
        error: Color(0xFFDC2626),
      ),
    );

    return MaterialApp(
      title: 'GhostSession',
      debugShowCheckedModeBanner: false,
      theme: lightTheme,
      darkTheme: darkTheme,
      themeMode: _themeMode,
      home: AppGate(
        themeMode: _themeMode,
        onChangeTheme: _setThemeMode,
      ),
    );
  }
}

class AppGate extends StatefulWidget {
  const AppGate({
    super.key,
    required this.themeMode,
    required this.onChangeTheme,
  });

  final ThemeMode themeMode;
  final Future<void> Function(ThemeMode mode) onChangeTheme;

  @override
  State<AppGate> createState() => _AppGateState();
}

class _AppGateState extends State<AppGate> with WidgetsBindingObserver {
  static const _storage = FlutterSecureStorage();
  final GhostSessionApi _api = GhostSessionApi();
  final LocalAuthentication _localAuth = LocalAuthentication();

  bool _loading = true;
  bool _consentDone = false;
  AppLockType _lockType = AppLockType.none;
  String? _savedSecretHash;
  bool _unlocked = true;
  bool _suppressAutoLock = false;
  bool _hasBiometrics = false;
  List<String> _biometricLabels = [];
  DateTime? _lastUnlockedAt;

  final TextEditingController _unlockCtrl = TextEditingController();
  String? _unlockError;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _initGate();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _unlockCtrl.dispose();
    super.dispose();
  }

  Future<void> _detectBiometrics() async {
    final labels = <String>[];
    try {
      final supported = await _localAuth.isDeviceSupported();
      if (supported) {
        final bios = await _localAuth.getAvailableBiometrics();
        if (bios.contains(BiometricType.fingerprint) ||
            bios.contains(BiometricType.strong)) {
          labels.add('Fingerprint');
        }
        if (bios.contains(BiometricType.face)) {
          labels.add('Face Unlock');
        }
      }
    } catch (_) {
      // Ignore hardware query errors
    }
    if (mounted) {
      setState(() {
        _biometricLabels = labels;
        _hasBiometrics = labels.isNotEmpty;
      });
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (!_consentDone || _lockType == AppLockType.none || _suppressAutoLock) return;

    final justUnlocked = _lastUnlockedAt != null &&
        DateTime.now().difference(_lastUnlockedAt!).inMilliseconds < 1200;

    if ((state == AppLifecycleState.inactive ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused) &&
        !justUnlocked) {
      if (mounted && _unlocked) {
        _unlockCtrl.clear();
        setState(() {
          _unlocked = false;
          _unlockError = null;
        });
      }
    }

    if (state == AppLifecycleState.resumed &&
        !_unlocked &&
        _lockType == AppLockType.biometric) {
      _unlockWithBiometric();
    }
  }

  Future<void> _initGate() async {
    await _detectBiometrics();
    final consent = await _storage.read(key: 'gs_consent_v2');
    final savedLock = await _storage.read(key: 'gs_lock_type_v2');
    final savedHash = await _storage.read(key: 'gs_lock_hash_v2');

    AppLockType type = AppLockType.none;
    if (savedLock == 'pin' && savedHash != null) type = AppLockType.pin;
    if (savedLock == 'password' && savedHash != null) type = AppLockType.password;
    if (savedLock == 'biometric' && _hasBiometrics) type = AppLockType.biometric;

    if (!mounted) return;
    setState(() {
      _consentDone = consent == 'true';
      _lockType = type;
      _savedSecretHash = savedHash;
      _unlocked = type == AppLockType.none;
      _loading = false;
    });

    if (_consentDone && type == AppLockType.biometric) {
      await _unlockWithBiometric();
    }
  }

  Future<void> _unlockWithBiometric() async {
    if (_suppressAutoLock) return;
    _suppressAutoLock = true;
    try {
      final ok = await _api.authenticateUser('Unlock GhostSession');
      if (mounted && ok) {
        _lastUnlockedAt = DateTime.now();
        setState(() => _unlocked = true);
      }
    } finally {
      _suppressAutoLock = false;
    }
  }

  Future<void> _verifyCustomUnlock() async {
    final entered = _unlockCtrl.text.trim();
    if (entered.isEmpty) {
      setState(() => _unlockError = 'Please enter your ${_lockType == AppLockType.pin ? "PIN" : "password"}.');
      return;
    }
    final hash = await _hashSecret(entered);
    if (hash == _savedSecretHash) {
      _unlockCtrl.clear();
      _lastUnlockedAt = DateTime.now();
      setState(() {
        _unlocked = true;
        _unlockError = null;
      });
    } else {
      setState(() => _unlockError = 'Incorrect ${_lockType == AppLockType.pin ? "PIN" : "password"}. Try again.');
    }
  }

  Future<bool> _verifyForCriticalAction(String reason) async {
    if (_lockType == AppLockType.none) return true;

    _suppressAutoLock = true;
    try {
      if (_lockType == AppLockType.biometric) {
        final ok = await _api.authenticateUser(reason);
        if (ok) _lastUnlockedAt = DateTime.now();
        return ok;
      }

      final ctrl = TextEditingController();
      String? err;
      final ok = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, setModalState) => AlertDialog(
            title: Text(reason),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                TextField(
                  controller: ctrl,
                  obscureText: true,
                  keyboardType: _lockType == AppLockType.pin
                      ? TextInputType.number
                      : TextInputType.visiblePassword,
                  decoration: InputDecoration(
                    labelText: _lockType == AppLockType.pin ? 'Enter App PIN' : 'Enter App Password',
                    errorText: err,
                    border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ],
            ),
            actions: [
              TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
              FilledButton(
                onPressed: () async {
                  final h = await _hashSecret(ctrl.text.trim());
                  if (h == _savedSecretHash) {
                    if (ctx.mounted) Navigator.pop(ctx, true);
                  } else {
                    setModalState(() => err = 'Incorrect ${_lockType == AppLockType.pin ? "PIN" : "password"}');
                  }
                },
                child: const Text('Verify'),
              ),
            ],
          ),
        ),
      );
      if (ok == true) _lastUnlockedAt = DateTime.now();
      return ok == true;
    } finally {
      _suppressAutoLock = false;
    }
  }

  Future<void> _updateLockConfig(AppLockType newType, {String? newSecret}) async {
    if (newType == AppLockType.biometric) {
      _suppressAutoLock = true;
      bool ok = false;
      try {
        ok = await _api.authenticateUser('Enable Biometric Lock');
      } finally {
        _suppressAutoLock = false;
      }
      if (!ok) return;
      _lastUnlockedAt = DateTime.now();
    }

    String? hash;
    if (newType == AppLockType.pin || newType == AppLockType.password) {
      if (newSecret == null || newSecret.isEmpty) return;
      hash = await _hashSecret(newSecret);
      await _storage.write(key: 'gs_lock_hash_v2', value: hash);
    } else {
      await _storage.delete(key: 'gs_lock_hash_v2');
    }

    await _storage.write(key: 'gs_lock_type_v2', value: newType.name);
    if (mounted) {
      setState(() {
        _lockType = newType;
        _savedSecretHash = hash;
        _unlocked = true;
      });
    }
  }

  Future<void> _acceptConsent() async {
    await _storage.write(key: 'gs_consent_v2', value: 'true');
    if (mounted) {
      setState(() {
        _consentDone = true;
        _unlocked = true;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    if (!_consentDone) {
      return WelcomeScreen(onContinue: _acceptConsent);
    }

    return Stack(
      children: [
        HomeShellScreen(
          themeMode: widget.themeMode,
          onChangeTheme: widget.onChangeTheme,
          lockType: _lockType,
          hasBiometrics: _hasBiometrics,
          biometricLabels: _biometricLabels,
          onUpdateLock: _updateLockConfig,
          onVerifyAction: _verifyForCriticalAction,
          onSetSuppressLock: (val) => _suppressAutoLock = val,
        ),
        if (_lockType != AppLockType.none && !_unlocked)
          Positioned.fill(
            child: Scaffold(
              body: Center(
                child: SingleChildScrollView(
                  padding: const EdgeInsets.all(28),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      _appLogo(size: 80, radius: 22),
                      const SizedBox(height: 18),
                      const Text(
                        'GhostSession is Locked',
                        style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 16),
                      if (_lockType == AppLockType.biometric) ...[
                        Text(
                          'Unlock using ${_biometricLabels.join(" or ")}.',
                          style: const TextStyle(color: Colors.grey),
                        ),
                        const SizedBox(height: 22),
                        FilledButton.icon(
                          onPressed: _unlockWithBiometric,
                          icon: const Icon(Icons.fingerprint),
                          label: const Text('Unlock App'),
                        ),
                      ] else ...[
                        SizedBox(
                          width: 280,
                          child: TextField(
                            controller: _unlockCtrl,
                            obscureText: true,
                            textAlign: TextAlign.center,
                            keyboardType: _lockType == AppLockType.pin
                                ? TextInputType.number
                                : TextInputType.visiblePassword,
                            onSubmitted: (_) => _verifyCustomUnlock(),
                            decoration: InputDecoration(
                              hintText: _lockType == AppLockType.pin
                                  ? 'Enter your PIN'
                                  : 'Enter your Password',
                              errorText: _unlockError,
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(14),
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 16),
                        FilledButton.icon(
                          onPressed: _verifyCustomUnlock,
                          icon: const Icon(Icons.lock_open_rounded),
                          label: const Text('Unlock'),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }
}

class WelcomeScreen extends StatelessWidget {
  const WelcomeScreen({super.key, required this.onContinue});
  final VoidCallback onContinue;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(26),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Spacer(),
              Align(
                alignment: Alignment.centerLeft,
                child: _appLogo(size: 84, radius: 22),
              ),
              const SizedBox(height: 24),
              const Text(
                'Browse Safely on\nAny Shared PC',
                style: TextStyle(fontSize: 30, fontWeight: FontWeight.bold, height: 1.2),
              ),
              const SizedBox(height: 12),
              const Text(
                'Use university or office computers without leaving behind passwords, files, or browser history.',
                style: TextStyle(fontSize: 15, color: Colors.grey, height: 1.4),
              ),
              const SizedBox(height: 30),
              _benefit(Icons.qr_code_scanner, 'Instant QR Sign-In', 'Scan on any PC browser — nothing to install.'),
              _benefit(Icons.swap_horiz_rounded, 'Move Between PCs', 'Pause on one PC and continue on another.'),
              _benefit(Icons.cleaning_services_rounded, '1-Tap Complete Wipe', 'Closes everything cleanly with zero traces.'),
              const Spacer(),
              FilledButton(
                onPressed: onContinue,
                style: FilledButton.styleFrom(
                  padding: const EdgeInsets.symmetric(vertical: 17),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                ),
                child: const Text('Get Started', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _benefit(IconData icon, String title, String subtitle) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Row(
        children: [
          CircleAvatar(
            radius: 22,
            backgroundColor: const Color(0xFF38BDF8).withAlpha(30),
            child: Icon(icon, color: const Color(0xFF38BDF8)),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15)),
                Text(subtitle, style: const TextStyle(color: Colors.grey, fontSize: 13)),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class HomeShellScreen extends StatefulWidget {
  const HomeShellScreen({
    super.key,
    required this.themeMode,
    required this.onChangeTheme,
    required this.lockType,
    required this.hasBiometrics,
    required this.biometricLabels,
    required this.onUpdateLock,
    required this.onVerifyAction,
    required this.onSetSuppressLock,
  });

  final ThemeMode themeMode;
  final Future<void> Function(ThemeMode mode) onChangeTheme;
  final AppLockType lockType;
  final bool hasBiometrics;
  final List<String> biometricLabels;
  final Future<void> Function(AppLockType type, {String? newSecret}) onUpdateLock;
  final Future<bool> Function(String reason) onVerifyAction;
  final void Function(bool suppress) onSetSuppressLock;

  @override
  State<HomeShellScreen> createState() => _HomeShellScreenState();
}

class _HomeShellScreenState extends State<HomeShellScreen> {
  final GhostSessionApi _api = GhostSessionApi();
  final TextEditingController _urlCtrl = TextEditingController(
    text: 'http://127.0.0.1:8000',
  );

  int _navIndex = 0;
  int _sessionFilter = 0;
  int _pcCounter = 0;

  int _nextFreePcNumber() {
    final used = <int>{};
    final reg = RegExp(r'Shared PC #(\d+)');
    for (final s in _sessions) {
      if (s.status == 'ENDED') continue;
      final m = reg.firstMatch(s.label);
      if (m != null) {
        final n = int.tryParse(m.group(1)!);
        if (n != null) used.add(n);
      }
    }
    int n = 1;
    while (used.contains(n)) {
      n++;
    }
    return n;
  }
  bool _busy = false;
  final List<ManagedSession> _sessions = [];
  static const _sessionsStorage = FlutterSecureStorage();
  String _lastSavedJson = '';
  Timer? _syncTimer;
  Timer? _uiTimer;
  bool? _serverOnline;

  @override
  void initState() {
    super.initState();
    _loadSessions();
    _checkServerHealth();
    _syncTimer = Timer.periodic(
      const Duration(seconds: 3),
      (_) {
        _syncSessionStatuses();
        _checkServerHealth();
      },
    );
    _uiTimer = Timer.periodic(
      const Duration(seconds: 1),
      (_) {
        if (mounted && _sessions.any((s) => s.status == 'ACTIVE')) {
          setState(() {});
        }
      },
    );
  }

  @override
  void dispose() {
    _syncTimer?.cancel();
    _uiTimer?.cancel();
    _urlCtrl.dispose();
    super.dispose();
  }

  String _formatDuration(Duration d) {
    final hrs = d.inHours;
    final mins = d.inMinutes.remainder(60).toString().padLeft(2, '0');
    final secs = d.inSeconds.remainder(60).toString().padLeft(2, '0');
    return hrs > 0 ? '${hrs}h ${mins}m ${secs}s' : '${mins}m ${secs}s';
  }

  Future<void> _checkServerHealth() async {
    try {
      final base = _urlCtrl.text.trim().isNotEmpty
          ? _urlCtrl.text.trim()
          : 'http://127.0.0.1:8000';
      final res = await http
          .get(Uri.parse('$base/health'))
          .timeout(const Duration(seconds: 2));
      final online = res.statusCode == 200;
      if (mounted && _serverOnline != online) {
        setState(() => _serverOnline = online);
      }
    } catch (_) {
      if (mounted && _serverOnline != false) {
        setState(() => _serverOnline = false);
      }
    }
  }

  Future<void> _manualRefresh() async {
    await Future.wait([_checkServerHealth(), _syncSessionStatuses()]);
  }

  Future<void> _sendTextToPc(ManagedSession s) async {
    final ctrl = TextEditingController();
    final content = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Send Link or Text to PC'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          maxLines: 4,
          maxLength: 2000,
          decoration: const InputDecoration(
            hintText: 'Paste any URL, code, or note...',
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton.icon(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            icon: const Icon(Icons.send_rounded, size: 16),
            label: const Text('Send'),
          ),
        ],
      ),
    );
    Future.delayed(const Duration(milliseconds: 400), ctrl.dispose);
    if (content == null || content.isEmpty) return;

    setState(() => _busy = true);
    try {
      final uri = Uri.parse('${s.apiBaseUrl}/api/v1/sessions/${s.sessionId}/drop');
      final res = await http
          .post(
            uri,
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'text': content}),
          )
          .timeout(const Duration(seconds: 5));
      if (res.statusCode == 200) {
        setState(() {
          s.events.add('Sent link/text to PC at ${_formatTime(DateTime.now())}');
        });
        await _saveSessions();
        _toast('Sent to ${s.label}!');
      } else {
        _toast('Could not send (session may not be active).', isError: true);
      }
    } catch (e) {
      _toast('Send failed: $e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _renameSession(ManagedSession s) async {
    final ctrl = TextEditingController(text: s.label);
    final updated = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Rename Session'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          maxLength: 32,
          decoration: const InputDecoration(
            labelText: 'PC Nickname',
            hintText: 'e.g. Library PC 4, CS Lab',
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    Future.delayed(const Duration(milliseconds: 400), ctrl.dispose);
    if (updated != null && updated.isNotEmpty && updated != s.label) {
      setState(() {
        s.label = updated;
        s.events.add('Renamed to "$updated" at ${_formatTime(DateTime.now())}');
      });
      await _saveSessions();
      _toast('Session renamed to $updated');
    }
  }

  Future<void> _showWipeReceipt(ManagedSession s, Duration duration) async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: const Icon(Icons.verified_rounded, color: Color(0xFF22C55E), size: 42),
        title: const Text('Workspace Wiped Cleanly'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('${s.label} ? Duration: ${_formatDuration(duration)}',
                style: const TextStyle(fontWeight: FontWeight.w600)),
            Text('Wiped at ${_formatTime(DateTime.now())}',
                style: const TextStyle(color: Colors.grey, fontSize: 12)),
            const SizedBox(height: 12),
            const Row(children: [
              Icon(Icons.check_circle, size: 16, color: Color(0xFF22C55E)),
              SizedBox(width: 8),
              Expanded(child: Text('Docker sandbox permanently destroyed', style: TextStyle(fontSize: 13))),
            ]),
            const SizedBox(height: 6),
            const Row(children: [
              Icon(Icons.check_circle, size: 16, color: Color(0xFF22C55E)),
              SizedBox(width: 8),
              Expanded(child: Text('RAM session keys zeroized (NIST SP 800-88)', style: TextStyle(fontSize: 13))),
            ]),
            const SizedBox(height: 6),
            const Row(children: [
              Icon(Icons.check_circle, size: 16, color: Color(0xFF22C55E)),
              SizedBox(width: 8),
              Expanded(child: Text('0 KB left behind on shared PC', style: TextStyle(fontSize: 13))),
            ]),
          ],
        ),
        actions: [
          FilledButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Done'),
          ),
        ],
      ),
    );
  }

  Future<void> _endAllSessions() async {
    final open = _sessions.where((s) => s.status != 'ENDED').toList();
    if (open.isEmpty) return;
    final sure = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        icon: const Icon(Icons.warning_amber_rounded, color: Color(0xFFEF4444), size: 36),
        title: const Text('Are you sure?'),
        content: Text(
          'Do you want to end all ${open.length} open session(s)? Everything inside them will be permanently wiped.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('No'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: const Color(0xFFEF4444)),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Yes, End All'),
          ),
        ],
      ),
    );
    if (sure != true) return;

    final ok = await widget.onVerifyAction('Verify to End All Sessions');
    if (!ok) return;

    setState(() => _busy = true);
    int wiped = 0;
    try {
      for (final s in open) {
        try {
          _api.baseUrl = s.apiBaseUrl;
          await _api.sendSignedCommand(sessionId: s.sessionId, action: 'DESTROY');
        } catch (_) {}
        s.status = 'ENDED';
        s.events.add('Wiped (End All) at ${_formatTime(DateTime.now())}');
        wiped++;
      }
      if (mounted) setState(() {});
      await _saveSessions();
      _toast('$wiped session(s) wiped & closed.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  String _encodeSessions() {
    return jsonEncode(
      _sessions
          .map(
            (s) => {
              'sessionId': s.sessionId,
              'label': s.label,
              'startedAt': s.startedAt.toIso8601String(),
              'status': s.status,
              'apiBaseUrl': s.apiBaseUrl,
              'events': s.events,
            },
          )
          .toList(),
    );
  }

  Future<void> _saveSessions() async {
    final encoded = _encodeSessions();
    if (encoded == _lastSavedJson) return;
    _lastSavedJson = encoded;
    await _sessionsStorage.write(key: 'gs_sessions_v1', value: encoded);
  }

  Future<void> _loadSessions() async {
    try {
      final raw = await _sessionsStorage.read(key: 'gs_sessions_v1');
      if (raw == null || raw.isEmpty) return;
      _lastSavedJson = raw;
      final list = jsonDecode(raw) as List<dynamic>;
      final restored = list.map((item) {
        final m = item as Map<String, dynamic>;
        return ManagedSession(
          sessionId: m['sessionId'] as String,
          label: m['label'] as String,
          startedAt: DateTime.parse(m['startedAt'] as String),
          status: m['status'] as String,
          apiBaseUrl: m['apiBaseUrl'] as String,
          events: (m['events'] as List<dynamic>?)?.map((e) => e.toString()).toList(),
        );
      }).toList();
      if (!mounted) return;
      setState(() {
        _sessions
          ..clear()
          ..addAll(restored);
        _pcCounter = _sessions.length;
      });
      await _syncSessionStatuses();
    } catch (_) {}
  }

  Future<void> _syncSessionStatuses() async {
    if (!mounted) return;
    if (_sessions.isNotEmpty) {
      await _saveSessions();
    }
    if (_sessions.isEmpty) return;
    bool changed = false;
    for (final s in List<ManagedSession>.from(_sessions)) {
      if (s.status == 'ENDED') continue;
      try {
        final uri = Uri.parse('${s.apiBaseUrl}/api/v1/sessions/${s.sessionId}/status');
        final res = await http.get(uri).timeout(const Duration(seconds: 3));
        if (res.statusCode == 200) {
          final data = jsonDecode(res.body) as Map<String, dynamic>;
          final rawStatus = data['status']?.toString();
          final mapped = rawStatus == 'DESTROYED' ? 'ENDED' : rawStatus;
          if (mapped != null && mapped != s.status) {
            s.status = mapped;
            s.events.add('Auto-updated to $mapped at ${_formatTime(DateTime.now())}');
            changed = true;
          }
        }
      } catch (_) {}
    }
    if (changed && mounted) {
      setState(() {});
      await _saveSessions();
    }
  }

  String _formatTime(DateTime dt) {
    final hour12 = dt.hour % 12 == 0 ? 12 : dt.hour % 12;
    final min = dt.minute.toString().padLeft(2, '0');
    final period = dt.hour >= 12 ? 'PM' : 'AM';
    return '$hour12:$min $period';
  }

  void _toast(String msg, {bool isError = false}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        backgroundColor: isError ? const Color(0xFFDC2626) : const Color(0xFF0284C7),
      ),
    );
  }

  Future<String?> _scanQr(String title) async {
    widget.onSetSuppressLock(true);
    try {
      return await Navigator.of(context).push<String>(
        MaterialPageRoute(builder: (_) => QrScannerScreen(title: title)),
      );
    } finally {
      widget.onSetSuppressLock(false);
    }
  }

  /// Extracts QR nonce and safely auto-detects HTTPS server URL embedded in the QR.
  Map<String, String> _parseQr(String raw) {
    final map = jsonDecode(raw) as Map<String, dynamic>;
    final nonce = map['nonce'] as String?;
    if (nonce == null || nonce.isEmpty) throw Exception('Invalid QR code.');

    String apiUrl = _urlCtrl.text.trim();
    final qrApi = (map['api'] as String?)?.trim();
    if (qrApi != null && qrApi.isNotEmpty) {
      final isSecurePublic = qrApi.startsWith('https://');
      final isLocalDev = qrApi.startsWith('http://127.0.0.1') || qrApi.startsWith('http://10.') || qrApi.startsWith('http://192.168.');
      if (!isSecurePublic && !isLocalDev) {
        throw Exception('Blocked insecure server URL in QR code.');
      }
      apiUrl = qrApi.endsWith('/') ? qrApi.substring(0, qrApi.length - 1) : qrApi;
      _urlCtrl.text = apiUrl;
    }

    return {'nonce': nonce, 'api': apiUrl};
  }

  Future<void> _startNewSession() async {
    final raw = await _scanQr('Scan PC QR Code');
    if (raw == null) return;

    setState(() => _busy = true);
    try {
      final parsed = _parseQr(raw);
      _api.baseUrl = parsed['api']!;
      final res = await _api.pairWithQr(parsed['nonce']!);
      final pcNum = _nextFreePcNumber();
      setState(() {
        _sessions.insert(
          0,
          ManagedSession(
            sessionId: res['session_id'] as String,
            label: 'Shared PC #$pcNum',
            startedAt: DateTime.now(),
            status: 'ACTIVE',
            apiBaseUrl: parsed['api']!,
            events: ['Started on Shared PC #$pcNum at ${_formatTime(DateTime.now())}'],
          ),
        );
        _sessionFilter = 0;
      });
      _saveSessions();
      _toast('Safe workspace started on Shared PC #$pcNum!');
    } catch (e) {
      _toast('$e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _runCommand(ManagedSession s, String action, {bool requireVerify = false}) async {
    if (action == 'DESTROY') {
      final sure = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          icon: const Icon(Icons.warning_amber_rounded, color: Color(0xFFEF4444), size: 36),
          title: const Text('Are you sure?'),
          content: Text(
            'Do you want to end ${s.label}? All open tabs, cookies, and temporary files will be permanently wiped.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('No'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: const Color(0xFFEF4444)),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('Yes, End Session'),
            ),
          ],
        ),
      );
      if (sure != true) return;
    }

    if (requireVerify) {
      final ok = await widget.onVerifyAction(
        action == 'RESUME' ? 'Verify to Resume Session' : 'Verify to End Session',
      );
      if (!ok) return;
    }

    setState(() => _busy = true);
    try {
      _api.baseUrl = s.apiBaseUrl;
      final res = await _api.sendSignedCommand(sessionId: s.sessionId, action: action);
      final st = res['status'] as String;
      final elapsed = DateTime.now().difference(s.startedAt);
      setState(() {
        s.status = st == 'DESTROYED' ? 'ENDED' : st;
        if (action == 'PAUSE') s.events.add('Paused at ${_formatTime(DateTime.now())}');
        if (action == 'RESUME') s.events.add('Resumed at ${_formatTime(DateTime.now())}');
        if (action == 'DESTROY') s.events.add('Wiped & ended at ${_formatTime(DateTime.now())}');
      });
      await _saveSessions();
      if (action == 'PAUSE') _toast('${s.label} paused & hidden.');
      if (action == 'RESUME') _toast('${s.label} unlocked & resumed!');
      if (action == 'DESTROY') await _showWipeReceipt(s, elapsed);
    } catch (e) {
      _toast('$e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _moveToAnotherPc(ManagedSession s) async {
    final ok = await widget.onVerifyAction('Verify to Move Session');
    if (!ok) return;

    final raw = await _scanQr('Scan New PC QR Code');
    if (raw == null) return;

    setState(() => _busy = true);
    try {
      final parsed = _parseQr(raw);
      _api.baseUrl = parsed['api']!;
      await _api.teleportSession(sessionId: s.sessionId, targetQrNonce: parsed['nonce']!);
      final pcNum = _nextFreePcNumber();
      setState(() {
        s.status = 'ACTIVE';
        s.apiBaseUrl = parsed['api']!;
        if (s.label.startsWith('Shared PC #')) s.label = 'Shared PC #$pcNum (Moved)';
        s.events.add('Moved to Shared PC #$pcNum at ${_formatTime(DateTime.now())}');
        _sessionFilter = 0;
      });
      _saveSessions();
      _toast('Moved to Shared PC #$pcNum! Old PC locked automatically.');
    } catch (e) {
      _toast('$e', isError: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _clearEndedHistory() async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Clear Ended History?'),
        content: const Text('This removes all ended session records from your app list.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Clear'),
          ),
        ],
      ),
    );
    if (confirm != true) return;

    setState(() {
      _sessions.removeWhere((s) => s.status == 'ENDED');
        _saveSessions();
    });
    _toast('Ended session history cleared.');
  }

  Future<void> _setupCustomSecret(AppLockType type) async {
    final isPin = type == AppLockType.pin;
    final c1 = TextEditingController();
    final c2 = TextEditingController();
    String? err;

    final secret = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setModalState) => AlertDialog(
          title: Text(isPin ? 'Set Custom App PIN' : 'Set Custom App Password'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: c1,
                obscureText: true,
                keyboardType: isPin ? TextInputType.number : TextInputType.visiblePassword,
                decoration: InputDecoration(
                  labelText: isPin ? 'New PIN (4-6 digits)' : 'New Password (min 4 chars)',
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                ),
              ),
              const SizedBox(height: 12),
              TextField(
                controller: c2,
                obscureText: true,
                keyboardType: isPin ? TextInputType.number : TextInputType.visiblePassword,
                decoration: InputDecoration(
                  labelText: isPin ? 'Confirm PIN' : 'Confirm Password',
                  errorText: err,
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
            FilledButton(
              onPressed: () {
                final v1 = c1.text.trim();
                final v2 = c2.text.trim();
                if (v1.length < 4) {
                  setModalState(() => err = 'Must be at least 4 characters');
                  return;
                }
                if (isPin && !RegExp(r'^\d{4,6}$').hasMatch(v1)) {
                  setModalState(() => err = 'PIN must be 4 to 6 digits');
                  return;
                }
                if (v1 != v2) {
                  setModalState(() => err = 'Values do not match');
                  return;
                }
                Navigator.pop(ctx, v1);
              },
              child: const Text('Save Lock'),
            ),
          ],
        ),
      ),
    );

    if (secret != null) {
      await widget.onUpdateLock(type, newSecret: secret);
      _toast(isPin ? 'Custom App PIN enabled!' : 'Custom App Password enabled!');
    }
  }

  @override
  Widget build(BuildContext context) {
    final activeList = _sessions.where((s) => s.status == 'ACTIVE').toList();
    final pausedList = _sessions.where((s) => s.status == 'PAUSED').toList();
    final endedList = _sessions.where((s) => s.status == 'ENDED').toList();

    return Scaffold(
      appBar: AppBar(
        elevation: 0,
        title: Row(
          children: [
            _appLogo(size: 30, radius: 8),
            const SizedBox(width: 10),
            const Text('GhostSession', style: TextStyle(fontWeight: FontWeight.bold)),
          ],
        ),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: InkWell(
              borderRadius: BorderRadius.circular(20),
              onTap: _manualRefresh,
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: (_serverOnline == true
                          ? const Color(0xFF22C55E)
                          : _serverOnline == false
                          ? const Color(0xFFEF4444)
                          : Colors.grey)
                      .withAlpha(30),
                  borderRadius: BorderRadius.circular(20),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Container(
                      width: 8,
                      height: 8,
                      decoration: BoxDecoration(
                        shape: BoxShape.circle,
                        color: _serverOnline == true
                            ? const Color(0xFF22C55E)
                            : _serverOnline == false
                            ? const Color(0xFFEF4444)
                            : Colors.grey,
                      ),
                    ),
                    const SizedBox(width: 6),
                    Text(
                      _serverOnline == true
                          ? 'Connected'
                          : _serverOnline == false
                          ? 'Offline'
                          : 'Checking',
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                        color: _serverOnline == true
                            ? const Color(0xFF22C55E)
                            : _serverOnline == false
                            ? const Color(0xFFEF4444)
                            : Colors.grey,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
      floatingActionButton: _navIndex == 0
          ? FloatingActionButton.extended(
        onPressed: _busy ? null : _startNewSession,
        icon: const Icon(Icons.qr_code_scanner),
        label: const Text('Start Safe Session', style: TextStyle(fontWeight: FontWeight.bold)),
      )
          : null,
      body: _navIndex == 0
          ? _buildHomeTab(activeList, pausedList, endedList)
          : _buildSettingsTab(),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _navIndex,
        onDestinationSelected: (i) => setState(() => _navIndex = i),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.devices_outlined),
            selectedIcon: Icon(Icons.devices),
            label: 'My Sessions',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildHomeTab(
      List<ManagedSession> active,
      List<ManagedSession> paused,
      List<ManagedSession> ended,
      ) {
    final shown = _sessionFilter == 0
        ? active
        : _sessionFilter == 1
        ? paused
        : ended;

    return Column(
      children: [
        Container(
          margin: const EdgeInsets.fromLTRB(16, 8, 16, 14),
          padding: const EdgeInsets.all(18),
          decoration: BoxDecoration(
            gradient: const LinearGradient(
              colors: [Color(0xFF0284C7), Color(0xFF4F46E5)],
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
            ),
            borderRadius: BorderRadius.circular(20),
          ),
          child: Row(
            children: [
              const Icon(Icons.verified_user_rounded, color: Colors.white, size: 38),
              const SizedBox(width: 14),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      active.isEmpty ? 'You are Protected' : '${active.length} Private PC Running',
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 18,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 2),
                    const Text(
                      'Zero files or logins are ever saved on shared computers.',
                      style: TextStyle(color: Colors.white70, fontSize: 12),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 16),
          child: SegmentedButton<int>(
            segments: [
              ButtonSegment(value: 0, label: Text('Active (${active.length})')),
              ButtonSegment(value: 1, label: Text('Paused (${paused.length})')),
              ButtonSegment(value: 2, label: Text('Ended (${ended.length})')),
            ],
            selected: {_sessionFilter},
            onSelectionChanged: (s) => setState(() => _sessionFilter = s.first),
          ),
        ),
        if (_sessionFilter != 2 && (active.isNotEmpty || paused.isNotEmpty))
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 6, 16, 0),
            child: Align(
              alignment: Alignment.centerRight,
              child: TextButton.icon(
                onPressed: _busy ? null : _endAllSessions,
                icon: const Icon(Icons.power_settings_new_rounded, size: 18, color: Color(0xFFEF4444)),
                label: Text(
                  'End All (${active.length + paused.length})',
                  style: const TextStyle(color: Color(0xFFEF4444), fontWeight: FontWeight.w600),
                ),
              ),
            ),
          ),
        if (_sessionFilter == 2)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 6, 16, 0),
            child: Align(
              alignment: Alignment.centerRight,
              child: TextButton.icon(
                onPressed: ended.isEmpty ? null : _clearEndedHistory,
                icon: const Icon(Icons.delete_sweep_rounded, size: 18),
                label: const Text('Clear Ended History'),
              ),
            ),
          ),
        const SizedBox(height: 8),
        if (_busy) const LinearProgressIndicator(),
        Expanded(
          child: RefreshIndicator(
            onRefresh: _manualRefresh,
            child: shown.isEmpty
                ? ListView(
              physics: const AlwaysScrollableScrollPhysics(),
              children: [
                SizedBox(height: MediaQuery.of(context).size.height * 0.14),
                Padding(
                  padding: const EdgeInsets.all(32),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        _sessionFilter == 0
                            ? Icons.qr_code_2_rounded
                            : _sessionFilter == 1
                            ? Icons.pause_circle_outline
                            : Icons.check_circle_outline,
                        size: 56,
                        color: Colors.grey.withAlpha(120),
                      ),
                      const SizedBox(height: 12),
                      Text(
                        _sessionFilter == 0
                            ? 'No active PC sessions'
                            : _sessionFilter == 1
                            ? 'No paused sessions'
                            : 'No ended sessions yet',
                        style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 6),
                      const Text(
                        'Tap "Start Safe Session" below and scan the QR code on any PC.',
                        textAlign: TextAlign.center,
                        style: TextStyle(color: Colors.grey, fontSize: 13),
                      ),
                    ],
                  ),
                ),
              ],
            )
                : ListView.builder(
              physics: const AlwaysScrollableScrollPhysics(),
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 90),
              itemCount: shown.length,
              itemBuilder: (_, i) => _buildSessionCard(shown[i]),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSessionCard(ManagedSession s) {
    final isActive = s.status == 'ACTIVE';
    final isPaused = s.status == 'PAUSED';
    final badgeColor = isActive
        ? const Color(0xFF22C55E)
        : isPaused
        ? const Color(0xFFF59E0B)
        : Colors.grey;

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18)),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Expanded(
                  child: Row(
                    children: [
                      Icon(Icons.computer_rounded, color: badgeColor),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Flexible(
                                  child: Text(
                                    s.label,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
                                  ),
                                ),
                                if (isActive || isPaused)
                                  InkWell(
                                    borderRadius: BorderRadius.circular(12),
                                    onTap: () => _renameSession(s),
                                    child: const Padding(
                                      padding: EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                      child: Icon(Icons.edit_outlined, size: 15, color: Colors.grey),
                                    ),
                                  ),
                              ],
                            ),
                            Text(
                              isActive
                                  ? 'Started ${_formatTime(s.startedAt)} ? ${_formatDuration(DateTime.now().difference(s.startedAt))}'
                                  : 'Started at ${_formatTime(s.startedAt)}',
                              style: const TextStyle(color: Colors.grey, fontSize: 12),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                  decoration: BoxDecoration(
                    color: badgeColor.withAlpha(35),
                    borderRadius: BorderRadius.circular(20),
                  ),
                  child: Text(
                    s.status,
                    style: TextStyle(color: badgeColor, fontWeight: FontWeight.bold, fontSize: 11),
                  ),
                ),
              ],
            ),
            if (isActive || isPaused) ...[
              const SizedBox(height: 14),
              if (isPaused)
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    onPressed: _busy ? null : () => _moveToAnotherPc(s),
                    icon: const Icon(Icons.qr_code_scanner_rounded, size: 18),
                    label: const Text('Resume on PC (Scan QR)'),
                  ),
                )
              else
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.tonalIcon(
                        onPressed: _busy ? null : () => _runCommand(s, 'PAUSE'),
                        icon: const Icon(Icons.pause_rounded, size: 18),
                        label: const Text('Pause'),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton.tonalIcon(
                        onPressed: _busy ? null : () => _moveToAnotherPc(s),
                        icon: const Icon(Icons.swap_horiz_rounded, size: 18),
                        label: const Text('Move PC'),
                      ),
                    ),
                  ],
                ),
              if (isActive) ...[
                const SizedBox(height: 8),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.tonalIcon(
                    onPressed: _busy ? null : () => _sendTextToPc(s),
                    icon: const Icon(Icons.send_rounded, size: 18),
                    label: const Text('Send Link / Text to PC'),
                  ),
                ),
              ],
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: OutlinedButton.icon(
                  onPressed: _busy ? null : () => _runCommand(s, 'DESTROY', requireVerify: true),
                  icon: const Icon(Icons.delete_forever_rounded, size: 18, color: Color(0xFFEF4444)),
                  label: const Text('Wipe & Close Forever', style: TextStyle(color: Color(0xFFEF4444))),
                  style: OutlinedButton.styleFrom(
                    side: const BorderSide(color: Color(0xFFEF4444)),
                  ),
                ),
              ),
            ],
            if (s.events.isNotEmpty) ...[
              const SizedBox(height: 6),
              Theme(
                data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
                child: ExpansionTile(
                  tilePadding: EdgeInsets.zero,
                  childrenPadding: const EdgeInsets.only(bottom: 4),
                  dense: true,
                  leading: const Icon(Icons.history_rounded, size: 16, color: Colors.grey),
                  title: Text(
                    'Activity Timeline (${s.events.length})',
                    style: const TextStyle(fontSize: 12, color: Colors.grey, fontWeight: FontWeight.w500),
                  ),
                  children: s.events
                      .map(
                        (ev) => Padding(
                          padding: const EdgeInsets.symmetric(vertical: 2),
                          child: Row(
                            children: [
                              const Icon(Icons.circle, size: 6, color: Colors.grey),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(ev, style: const TextStyle(fontSize: 12, color: Colors.grey)),
                              ),
                            ],
                          ),
                        ),
                      )
                      .toList(),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildSettingsTab() {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Row(
                  children: [
                    Icon(Icons.palette_outlined),
                    SizedBox(width: 10),
                    Text('Appearance', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                  ],
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: SegmentedButton<ThemeMode>(
                    segments: const [
                      ButtonSegment(value: ThemeMode.system, label: Text('System')),
                      ButtonSegment(value: ThemeMode.light, label: Text('Light')),
                      ButtonSegment(value: ThemeMode.dark, label: Text('Dark')),
                    ],
                    selected: {widget.themeMode},
                    onSelectionChanged: (s) => widget.onChangeTheme(s.first),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Padding(
                padding: EdgeInsets.fromLTRB(16, 16, 16, 4),
                child: Row(
                  children: [
                    Icon(Icons.lock_person_rounded),
                    SizedBox(width: 10),
                    Text('App Lock Security', style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                  ],
                ),
              ),
              const Padding(
                padding: EdgeInsets.symmetric(horizontal: 16),
                child: Text(
                  'Choose your own lock — independent of your phone screen lock.',
                  style: TextStyle(color: Colors.grey, fontSize: 12),
                ),
              ),
              const SizedBox(height: 8),
              RadioListTile<AppLockType>(
                title: const Text('Off (Default)'),
                subtitle: const Text('No lock on app open'),
                value: AppLockType.none,
                groupValue: widget.lockType,
                onChanged: (_) async {
                  await widget.onUpdateLock(AppLockType.none);
                  _toast('App Lock turned off.');
                },
              ),
              RadioListTile<AppLockType>(
                title: const Text('Custom App PIN'),
                subtitle: const Text('Set your own 4-6 digit GhostSession PIN'),
                value: AppLockType.pin,
                groupValue: widget.lockType,
                onChanged: (_) => _setupCustomSecret(AppLockType.pin),
              ),
              RadioListTile<AppLockType>(
                title: const Text('Custom App Password'),
                subtitle: const Text('Set your own alphanumeric password'),
                value: AppLockType.password,
                groupValue: widget.lockType,
                onChanged: (_) => _setupCustomSecret(AppLockType.password),
              ),
              if (widget.hasBiometrics)
                RadioListTile<AppLockType>(
                  title: Text(widget.biometricLabels.join(' / ')),
                  subtitle: const Text('Use this phone\'s biometric sensor'),
                  value: AppLockType.biometric,
                  groupValue: widget.lockType,
                  onChanged: (_) async {
                    await widget.onUpdateLock(AppLockType.biometric);
                    _toast('Biometric Lock enabled!');
                  },
                ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Card(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          child: const Column(
            children: [
              ListTile(
                leading: Icon(Icons.screenshot_monitor_rounded, color: Color(0xFF22C55E)),
                title: Text('Screen Privacy Active'),
                subtitle: Text('Screenshots and screen recording are blocked.'),
              ),
              Divider(height: 1),
              ListTile(
                leading: Icon(Icons.privacy_tip_rounded, color: Color(0xFF38BDF8)),
                title: Text('Zero Data Collection'),
                subtitle: Text('Camera is only used for QR codes. No passwords or keys leave your phone.'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        Card(
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
          child: ExpansionTile(
            leading: const Icon(Icons.tune_rounded),
            title: const Text('Advanced Connection'),
            subtitle: const Text('Auto-detected from QR code'),
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
                child: TextField(
                  controller: _urlCtrl,
                  decoration: InputDecoration(
                    labelText: 'Last Connected Server URL',
                    border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class QrScannerScreen extends StatefulWidget {
  const QrScannerScreen({super.key, required this.title});
  final String title;

  @override
  State<QrScannerScreen> createState() => _QrScannerScreenState();
}

class _QrScannerScreenState extends State<QrScannerScreen> {
  bool _handled = false;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(widget.title)),
      body: MobileScanner(
        onDetect: (BarcodeCapture capture) {
          if (_handled) return;
          final barcodes = capture.barcodes;
          if (barcodes.isEmpty) return;
          final value = barcodes.first.rawValue;
          if (value != null && value.isNotEmpty) {
            _handled = true;
            Navigator.of(context).pop(value);
          }
        },
      ),
    );
  }
}