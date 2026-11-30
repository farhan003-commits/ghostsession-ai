import 'dart:collection';
import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class CryptoService {
  static const _storage = FlutterSecureStorage();
  static const _edSeedKey = 'gs_ed25519_seed_v2';
  static const _deviceIdKey = 'gs_device_id_v2';

  final _ed25519 = Ed25519();
  final _x25519 = X25519();

  /// Returns persistent hardware-backed Ed25519 keypair from Android Keystore.
  Future<SimpleKeyPair> getOrCreateEd25519KeyPair() async {
    final existing = await _storage.read(key: _edSeedKey);
    if (existing != null && existing.isNotEmpty) {
      final seed = base64Url.decode(existing);
      return _ed25519.newKeyPairFromSeed(seed);
    }
    final kp = await _ed25519.newKeyPair();
    final seed = await kp.extractPrivateKeyBytes();
    await _storage.write(key: _edSeedKey, value: base64Url.encode(seed));
    return kp;
  }

  Future<String> getEd25519PublicKeyB64() async {
    final kp = await getOrCreateEd25519KeyPair();
    final pub = await kp.extractPublicKey();
    return base64Url.encode(pub.bytes);
  }

  Future<String> getOrCreateDeviceId() async {
    final existing = await _storage.read(key: _deviceIdKey);
    if (existing != null && existing.isNotEmpty) return existing;
    final id = 'android_${randomNonce(8)}';
    await _storage.write(key: _deviceIdKey, value: id);
    return id;
  }

  /// Generates a fresh ephemeral X25519 keypair for a single 60s QR handshake.
  Future<String> generateEphemeralX25519PublicKeyB64() async {
    final kp = await _x25519.newKeyPair();
    final pub = await kp.extractPublicKey();
    return base64Url.encode(pub.bytes);
  }

  /// Signs canonical sorted JSON payload matching Python backend byte-for-byte.
  Future<String> signCommand(Map<String, dynamic> payload) async {
    final sorted = SplayTreeMap<String, dynamic>.from(payload);
    final canonicalBytes = utf8.encode(jsonEncode(sorted));
    final kp = await getOrCreateEd25519KeyPair();
    final signature = await _ed25519.sign(canonicalBytes, keyPair: kp);
    return base64Url.encode(signature.bytes);
  }

  /// Cryptographically secure random nonce (never uses insecure Random()).
  String randomNonce([int byteLength = 16]) {
    final rng = Random.secure();
    final bytes = List<int>.generate(byteLength, (_) => rng.nextInt(256));
    return base64Url.encode(bytes);
  }
}