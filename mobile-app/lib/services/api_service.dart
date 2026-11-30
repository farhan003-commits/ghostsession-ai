import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:local_auth/local_auth.dart';

import 'crypto_service.dart';

typedef JsonMap = Map<String, dynamic>;

class GhostSessionApi {
  GhostSessionApi({
    this.baseUrl = 'http://127.0.0.1:8000',
    CryptoService? crypto,
  }) : _crypto = crypto ?? CryptoService();

  String baseUrl;
  final CryptoService _crypto;
  final LocalAuthentication _localAuth = LocalAuthentication();
  final Map<String, int> _seqCounters = {};

  int _nextSeq(String sessionId) {
    final next = (_seqCounters[sessionId] ?? 0) + 1;
    _seqCounters[sessionId] = next;
    return next;
  }

  /// Require Android Biometric / Device PIN before critical actions.
  Future<bool> authenticateUser(String reason) async {
    try {
      final supported = await _localAuth.isDeviceSupported();
      if (!supported) return true;
      return await _localAuth.authenticate(localizedReason: reason);
    } catch (_) {
      return false;
    }
  }

  /// Step 1: Pair with a Lab PC's 60-second single-use QR code.
  Future<JsonMap> pairWithQr(String qrNonce) async {
    final x25519Pub = await _crypto.generateEphemeralX25519PublicKeyB64();
    final ed25519Pub = await _crypto.getEd25519PublicKeyB64();
    final deviceId = await _crypto.getOrCreateDeviceId();

    final res = await http.post(
      Uri.parse('$baseUrl/api/v1/qr/pair'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'nonce': qrNonce,
        'mobile_x25519_pub_b64': x25519Pub,
        'mobile_ed25519_pub_b64': ed25519Pub,
        'device_id': deviceId,
      }),
    );

    final body = jsonDecode(res.body) as JsonMap;
    if (res.statusCode != 200) {
      throw Exception(body['detail'] ?? 'Pairing failed (${res.statusCode})');
    }
    return body;
  }

  /// Step 2: Send Ed25519-signed PAUSE, RESUME, SOFT_LOCK, or DESTROY command.
  Future<JsonMap> sendSignedCommand({
    required String sessionId,
    required String action,
  }) async {
    final payload = JsonMap.of({
      'session_id': sessionId,
      'action': action,
      'seq_id': _nextSeq(sessionId),
      'nonce': _crypto.randomNonce(12),
      'timestamp_utc': DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000,
    });
    final sig = await _crypto.signCommand(payload);

    final res = await http.post(
      Uri.parse('$baseUrl/api/v1/sessions/command'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({...payload, 'signature_b64': sig}),
    );

    final body = jsonDecode(res.body) as JsonMap;
    if (res.statusCode != 200) {
      throw Exception(body['detail'] ?? 'Command failed (${res.statusCode})');
    }
    return body;
  }

  /// Step 3: Cross-PC Session Teleport to a new Lab PC's QR code.
  Future<JsonMap> teleportSession({
    required String sessionId,
    required String targetQrNonce,
  }) async {
    final payload = JsonMap.of({
      'session_id': sessionId,
      'qr_nonce': targetQrNonce,
      'seq_id': _nextSeq(sessionId),
      'cmd_nonce': _crypto.randomNonce(12),
      'timestamp_utc': DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000,
    });
    final sig = await _crypto.signCommand(payload);

    final res = await http.post(
      Uri.parse('$baseUrl/api/v1/sessions/teleport'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({...payload, 'signature_b64': sig}),
    );

    final body = jsonDecode(res.body) as JsonMap;
    if (res.statusCode != 200) {
      throw Exception(body['detail'] ?? 'Teleport failed (${res.statusCode})');
    }
    return body;
  }
}