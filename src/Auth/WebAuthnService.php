<?php
declare(strict_types=1);

namespace App\Auth;

use App\Config;
use App\Security\SettingsStore;

/**
 * Self-contained WebAuthn / FIDO2 Passkey cryptographic verification engine (PHP 8.1+ + OpenSSL).
 *
 * Supports:
 * - ES256 (ECDSA P-256 / prime256v1, COSE alg -7) — iOS Face ID, macOS Touch ID, Android, Windows Hello, YubiKey
 * - RS256 (RSA PKCS#1 v1.5 SHA-256, COSE alg -257) — Windows Hello TPM & legacy authenticators
 * - Discoverable (passwordless / resident) credentials and non-resident credentials
 * - Single-use atomic challenges in storage/challenges/ (5-minute TTL)
 * - Strict RP ID hash, Origin binding, User Present (UP) flag, and signCount rollback checks
 */
class WebAuthnService
{
    private const CHALLENGE_TTL = 300; // 5 minutes

    public static function base64UrlEncode(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $b64): string
    {
        $b64 = strtr($b64, '-_', '+/');
        $pad = strlen($b64) % 4;
        if ($pad > 0) {
            $b64 .= str_repeat('=', 4 - $pad);
        }
        $decoded = base64_decode($b64, true);
        if ($decoded === false) {
            throw new \InvalidArgumentException('Invalid base64url encoding.');
        }
        return $decoded;
    }

    /**
     * Resolve Relying Party ID (hostname without port) from canonical app URL.
     */
    public static function resolveRpId(): string
    {
        $url = Config::appUrl();
        $host = strtolower((string)(parse_url($url, PHP_URL_HOST) ?: 'localhost'));
        return $host !== '' ? $host : 'localhost';
    }

    /**
     * Resolve configured Android Passkey apps (from SettingsStore + optional config.inc.php).
     *
     * @return array<int, array{package_name: string, sha256_cert_fingerprints: string[]}>
     */
    public static function resolveAndroidApps(): array
    {
        $fromStore = SettingsStore::get('android_passkey_apps', []);
        $fromCfg   = Config::get('android_passkey_apps', []);
        $merged = array_merge(
            is_array($fromCfg) ? $fromCfg : [],
            is_array($fromStore) ? $fromStore : []
        );

        $byPkg = [];
        foreach ($merged as $app) {
            if (!is_array($app) || empty($app['package_name'])) {
                continue;
            }
            $pkg = trim((string)$app['package_name']);
            $fps = [];
            foreach ((array)($app['sha256_cert_fingerprints'] ?? []) as $fp) {
                $fp = strtoupper(trim((string)$fp));
                if (preg_match('/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/', $fp)) {
                    $fps[] = $fp;
                }
            }
            if (!empty($fps)) {
                $existing = $byPkg[$pkg] ?? [];
                $byPkg[$pkg] = array_values(array_unique(array_merge($existing, $fps)));
            }
        }

        $out = [];
        foreach ($byPkg as $pkg => $fps) {
            $out[] = [
                'package_name'             => $pkg,
                'sha256_cert_fingerprints' => $fps,
            ];
        }
        return $out;
    }

    /**
     * Convert a SHA-256 certificate fingerprint (AA:BB:...) to Android WebAuthn origin ("android:apk-key-hash:...").
     */
    public static function androidOriginFromFingerprint(string $sha256ColonHex): ?string
    {
        $hex = preg_replace('/[^0-9a-fA-F]/', '', $sha256ColonHex) ?? '';
        if (strlen($hex) !== 64) {
            return null;
        }
        $bin = @hex2bin($hex);
        if ($bin === false) {
            return null;
        }
        return 'android:apk-key-hash:' . self::base64UrlEncode($bin);
    }

    /**
     * Resolve allowed WebAuthn origins (canonical HTTPS/localhost web origin + configured Android APK key-hash origins).
     *
     * @return string[]
     */
    public static function resolveAllowedOrigins(): array
    {
        $url = Config::appUrl();
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? 'https'));
        $host = strtolower((string)($parts['host'] ?? 'localhost'));
        $port = isset($parts['port']) ? (int)$parts['port'] : null;

        $origin = $scheme . '://' . $host;
        if ($port !== null && !(($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80))) {
            $origin .= ':' . $port;
        }

        $origins = [$origin];
        foreach (self::resolveAndroidApps() as $app) {
            foreach ($app['sha256_cert_fingerprints'] as $fp) {
                $ao = self::androidOriginFromFingerprint($fp);
                if ($ao !== null) {
                    $origins[] = $ao;
                }
            }
        }
        return array_values(array_unique($origins));
    }

    public static function rpName(): string
    {
        return 'Dynamic API Platform';
    }

    private static function challengeDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/challenges';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    /**
     * Issue a single-use cryptographic WebAuthn challenge stored on disk.
     * Supports optional $extra metadata (e.g. transaction payload_hash & summary for FIDO2 Step-Up Approval).
     *
     * @return array{challenge_id: string, challenge: string, expires_in: int}
     */
    public static function issueChallenge(string $purpose, ?string $userId = null, array $extra = [], int $ttl = self::CHALLENGE_TTL): array
    {
        $id = bin2hex(random_bytes(16));
        $challenge = self::base64UrlEncode(random_bytes(32));
        $now = time();
        $ttl = max(30, min(600, $ttl));

        $record = array_merge($extra, [
            'id'         => $id,
            'purpose'    => $purpose,
            'user_id'    => $userId,
            'challenge'  => $challenge,
            'issued_at'  => $now,
            'expires_at' => $now + $ttl,
        ]);

        $file = self::challengeDir() . '/webauthn_' . $id . '.json';
        @file_put_contents($file, json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);

        // Occasional GC
        if (mt_rand(1, 40) === 1) {
            self::gc();
        }

        return [
            'challenge_id' => $id,
            'challenge'    => $challenge,
            'expires_in'   => $ttl,
        ];
    }

    /**
     * Atomically consume a single-use WebAuthn challenge (prevents replay attacks).
     */
    public static function consumeChallenge(string $challengeId, string $expectedPurpose, ?string $expectedUserId = null): array
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $challengeId)) {
            throw new \RuntimeException('Invalid passkey challenge ID.');
        }

        $file = self::challengeDir() . '/webauthn_' . $challengeId . '.json';
        $claimed = $file . '.used.' . bin2hex(random_bytes(4));
        if (!@rename($file, $claimed)) {
            throw new \RuntimeException('Passkey challenge expired or already used. Please try again.');
        }

        $record = json_decode((string)@file_get_contents($claimed), true);
        @unlink($claimed);

        if (!is_array($record) || time() > (int)($record['expires_at'] ?? 0)) {
            throw new \RuntimeException('Passkey challenge has expired. Please try again.');
        }
        if (($record['purpose'] ?? '') !== $expectedPurpose) {
            throw new \RuntimeException('Passkey challenge purpose mismatch.');
        }
        if ($expectedUserId !== null && ($record['user_id'] ?? '') !== $expectedUserId) {
            throw new \RuntimeException('Passkey challenge does not match your account.');
        }

        return $record;
    }

    /**
     * Verify WebAuthn registration response (navigator.credentials.create) and extract public key PEM.
     *
     * @return array{credential_id: string, public_key_pem: string, alg: int, sign_count: int, aaguid: string}
     */
    public static function verifyRegistration(
        string $clientDataJsonB64,
        string $attestationObjectB64,
        string $expectedChallenge
    ): array {
        $clientDataRaw = self::base64UrlDecode($clientDataJsonB64);
        $clientData = json_decode($clientDataRaw, true);
        if (!is_array($clientData)) {
            throw new \RuntimeException('Invalid clientDataJSON.');
        }

        if (($clientData['type'] ?? '') !== 'webauthn.create') {
            throw new \RuntimeException('Unexpected WebAuthn ceremony type.');
        }
        if (!empty($clientData['crossOrigin'])) {
            throw new \RuntimeException('Cross-origin WebAuthn registration is not allowed.');
        }
        if (!hash_equals($expectedChallenge, (string)($clientData['challenge'] ?? ''))) {
            throw new \RuntimeException('WebAuthn challenge verification failed.');
        }
        self::assertOriginAllowed((string)($clientData['origin'] ?? ''));

        $attBin = self::base64UrlDecode($attestationObjectB64);
        $offset = 0;
        $attObj = self::cborDecode($attBin, $offset);
        if (!is_array($attObj) || !isset($attObj['authData']) || !is_string($attObj['authData'])) {
            throw new \RuntimeException('Invalid WebAuthn attestationObject.');
        }

        $authData = $attObj['authData'];
        if (strlen($authData) < 55) {
            throw new \RuntimeException('Truncated authenticatorData.');
        }

        $rpIdHash = substr($authData, 0, 32);
        $expectedRpHash = hash('sha256', self::resolveRpId(), true);
        if (!hash_equals($expectedRpHash, $rpIdHash)) {
            throw new \RuntimeException('WebAuthn RP ID hash mismatch.');
        }

        $flags = ord($authData[32]);
        $userPresent = ($flags & 0x01) !== 0;
        $attestedCredData = ($flags & 0x40) !== 0;
        if (!$userPresent) {
            throw new \RuntimeException('User presence check failed.');
        }
        if (!$attestedCredData) {
            throw new \RuntimeException('Attested credential data missing.');
        }

        $signCount = unpack('N', substr($authData, 33, 4))[1];
        $aaguidBin = substr($authData, 37, 16);
        $aaguidHex = bin2hex($aaguidBin);
        $aaguid = sprintf(
            '%s-%s-%s-%s-%s',
            substr($aaguidHex, 0, 8),
            substr($aaguidHex, 8, 4),
            substr($aaguidHex, 12, 4),
            substr($aaguidHex, 16, 4),
            substr($aaguidHex, 20, 12)
        );

        $credIdLen = unpack('n', substr($authData, 53, 2))[1];
        if ($credIdLen <= 0 || $credIdLen > 1023 || strlen($authData) < (55 + $credIdLen)) {
            throw new \RuntimeException('Invalid credential ID length.');
        }

        $credIdBin = substr($authData, 55, $credIdLen);
        $coseOffset = 55 + $credIdLen;
        $coseKey = self::cborDecode($authData, $coseOffset);
        if (!is_array($coseKey)) {
            throw new \RuntimeException('Invalid COSE public key structure.');
        }

        $converted = self::coseKeyToPem($coseKey);
        if (@openssl_pkey_get_public($converted['pem']) === false) {
            throw new \RuntimeException('Failed to load derived WebAuthn public key.');
        }

        return [
            'credential_id'  => self::base64UrlEncode($credIdBin),
            'public_key_pem' => $converted['pem'],
            'alg'            => $converted['alg'],
            'sign_count'     => (int)$signCount,
            'aaguid'         => $aaguid,
        ];
    }

    /**
     * Verify WebAuthn authentication assertion (navigator.credentials.get).
     *
     * @return array{sign_count: int, user_verified: bool, clone_suspected: bool}
     */
    public static function verifyAssertion(
        string $clientDataJsonB64,
        string $authenticatorDataB64,
        string $signatureB64,
        string $expectedChallenge,
        string $publicKeyPem,
        int $storedSignCount = 0
    ): array {
        $clientDataRaw = self::base64UrlDecode($clientDataJsonB64);
        $clientData = json_decode($clientDataRaw, true);
        if (!is_array($clientData)) {
            throw new \RuntimeException('Invalid clientDataJSON.');
        }

        if (($clientData['type'] ?? '') !== 'webauthn.get') {
            throw new \RuntimeException('Unexpected WebAuthn assertion type.');
        }
        if (!empty($clientData['crossOrigin'])) {
            throw new \RuntimeException('Cross-origin WebAuthn assertion is not allowed.');
        }
        if (!hash_equals($expectedChallenge, (string)($clientData['challenge'] ?? ''))) {
            throw new \RuntimeException('WebAuthn challenge verification failed.');
        }
        self::assertOriginAllowed((string)($clientData['origin'] ?? ''));

        $authData = self::base64UrlDecode($authenticatorDataB64);
        if (strlen($authData) < 37) {
            throw new \RuntimeException('Truncated authenticatorData.');
        }

        $rpIdHash = substr($authData, 0, 32);
        $expectedRpHash = hash('sha256', self::resolveRpId(), true);
        if (!hash_equals($expectedRpHash, $rpIdHash)) {
            throw new \RuntimeException('WebAuthn RP ID hash mismatch.');
        }

        $flags = ord($authData[32]);
        $userPresent = ($flags & 0x01) !== 0;
        $userVerified = ($flags & 0x04) !== 0;
        if (!$userPresent) {
            throw new \RuntimeException('User presence verification failed.');
        }

        $newSignCount = (int)unpack('N', substr($authData, 33, 4))[1];
        $signature = self::base64UrlDecode($signatureB64);

        $clientDataHash = hash('sha256', $clientDataRaw, true);
        $signedPayload = $authData . $clientDataHash;

        $pubKey = @openssl_pkey_get_public($publicKeyPem);
        if ($pubKey === false) {
            throw new \RuntimeException('Stored passkey public key is invalid.');
        }

        $verified = openssl_verify($signedPayload, $signature, $pubKey, OPENSSL_ALGO_SHA256);
        if ($verified !== 1) {
            throw new \RuntimeException('Passkey cryptographic signature verification failed.');
        }

        // Spec Section 7.2 Step 21: if either counter > 0 and new <= stored (including reset to 0), credential may be cloned
        $cloneSuspected = (($storedSignCount > 0 || $newSignCount > 0) && $newSignCount <= $storedSignCount);

        return [
            'sign_count'      => $newSignCount,
            'user_verified'   => $userVerified,
            'clone_suspected' => $cloneSuspected,
        ];
    }

    private static function assertOriginAllowed(string $origin): void
    {
        $origin = rtrim(trim($origin), '/');
        $isAndroid = str_starts_with($origin, 'android:apk-key-hash:');
        foreach (self::resolveAllowedOrigins() as $allowed) {
            $allowed = rtrim(trim($allowed), '/');
            if ($isAndroid) {
                if (hash_equals($allowed, $origin)) {
                    return;
                }
            } else {
                if (hash_equals(strtolower($allowed), strtolower($origin))) {
                    return;
                }
            }
        }
        throw new \RuntimeException("WebAuthn origin '{$origin}' is not allowed.");
    }

    /**
     * Convert COSE_Key map (ES256 / RS256) to PEM SubjectPublicKeyInfo.
     *
     * @return array{pem: string, alg: int}
     */
    public static function coseKeyToPem(array $cose): array
    {
        $kty = (int)($cose[1] ?? 0);
        $alg = (int)($cose[3] ?? 0);

        // EC2 (kty=2), ES256 (alg=-7), curve P-256 (crv=-1 => 1)
        if ($kty === 2 && $alg === -7) {
            $crv = (int)($cose[-1] ?? 0);
            $x = $cose[-2] ?? null;
            $y = $cose[-3] ?? null;
            if ($crv !== 1 || !is_string($x) || !is_string($y)) {
                throw new \RuntimeException('Unsupported EC2 curve or missing coordinates.');
            }
            $x = str_pad($x, 32, "\x00", STR_PAD_LEFT);
            $y = str_pad($y, 32, "\x00", STR_PAD_LEFT);
            if (strlen($x) !== 32 || strlen($y) !== 32) {
                throw new \RuntimeException('Invalid P-256 coordinate length.');
            }
            // SubjectPublicKeyInfo header for EC prime256v1 uncompressed point
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d03010703420004') . $x . $y;
            return [
                'alg' => -7,
                'pem' => self::derToPem($der),
            ];
        }

        // RSA (kty=3), RS256 (alg=-257) — enforce minimum 2048-bit modulus
        if ($kty === 3 && $alg === -257) {
            $n = $cose[-1] ?? null;
            $e = $cose[-2] ?? null;
            if (!is_string($n) || !is_string($e) || $n === '' || $e === '') {
                throw new \RuntimeException('Missing RSA modulus or exponent in COSE key.');
            }
            if (strlen(ltrim($n, "\x00")) < 256) {
                throw new \RuntimeException('RSA public key must be at least 2048 bits.');
            }
            $rsaSeq = self::derSequence(self::derInteger($n) . self::derInteger($e));
            $algId  = hex2bin('300d06092a864886f70d0101010500'); // rsaEncryption + NULL
            $bitStr = self::derBitString($rsaSeq);
            $der    = self::derSequence($algId . $bitStr);
            return [
                'alg' => -257,
                'pem' => self::derToPem($der),
            ];
        }

        throw new \RuntimeException("Unsupported WebAuthn key type/algorithm (kty={$kty}, alg={$alg}).");
    }

    private static function derToPem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function derLength(int $len): string
    {
        if ($len < 128) {
            return chr($len);
        }
        $bytes = '';
        while ($len > 0) {
            $bytes = chr($len & 0xFF) . $bytes;
            $len >>= 8;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function derInteger(string $bin): string
    {
        $bin = ltrim($bin, "\x00");
        if ($bin === '') {
            $bin = "\x00";
        }
        if ((ord($bin[0]) & 0x80) !== 0) {
            $bin = "\x00" . $bin;
        }
        return "\x02" . self::derLength(strlen($bin)) . $bin;
    }

    private static function derSequence(string $content): string
    {
        return "\x30" . self::derLength(strlen($content)) . $content;
    }

    private static function derBitString(string $content): string
    {
        $payload = "\x00" . $content;
        return "\x03" . self::derLength(strlen($payload)) . $payload;
    }

    /**
     * Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject & COSE_Key.
     */
    public static function cborDecode(string $bin, int &$offset, int $depth = 0): mixed
    {
        if ($depth > 16) {
            throw new \RuntimeException('CBOR nesting too deep.');
        }
        $len = strlen($bin);
        if ($offset >= $len) {
            throw new \RuntimeException('Unexpected end of CBOR data.');
        }

        $initial = ord($bin[$offset++]);
        $major = $initial >> 5;
        $ai = $initial & 0x1F;

        // Indefinite length items (ai === 31) with strict size/element bounds
        if ($ai === 31) {
            if ($major === 2 || $major === 3) {
                $out = '';
                $chunks = 0;
                while ($offset < $len && ord($bin[$offset]) !== 0xFF) {
                    if (++$chunks > 1000 || strlen($out) > 65536) {
                        throw new \RuntimeException('Indefinite CBOR string size limit exceeded.');
                    }
                    $part = self::cborDecode($bin, $offset, $depth + 1);
                    if (!is_string($part)) {
                        throw new \RuntimeException('Invalid chunk in indefinite CBOR string.');
                    }
                    $out .= $part;
                }
                if ($offset >= $len) {
                    throw new \RuntimeException('Unterminated indefinite CBOR string.');
                }
                $offset++;
                return $out;
            }
            if ($major === 4) {
                $arr = [];
                while ($offset < $len && ord($bin[$offset]) !== 0xFF) {
                    if (count($arr) >= 1000) {
                        throw new \RuntimeException('Indefinite CBOR array size limit exceeded.');
                    }
                    $arr[] = self::cborDecode($bin, $offset, $depth + 1);
                }
                if ($offset >= $len) {
                    throw new \RuntimeException('Unterminated indefinite CBOR array.');
                }
                $offset++;
                return $arr;
            }
            if ($major === 5) {
                $map = [];
                while ($offset < $len && ord($bin[$offset]) !== 0xFF) {
                    if (count($map) >= 1000) {
                        throw new \RuntimeException('Indefinite CBOR map size limit exceeded.');
                    }
                    $k = self::cborDecode($bin, $offset, $depth + 1);
                    $v = self::cborDecode($bin, $offset, $depth + 1);
                    if (!is_int($k) && !is_string($k)) {
                        throw new \RuntimeException('CBOR map key must be integer or string.');
                    }
                    $map[$k] = $v;
                }
                if ($offset >= $len) {
                    throw new \RuntimeException('Unterminated indefinite CBOR map.');
                }
                $offset++;
                return $map;
            }
            throw new \RuntimeException('Invalid CBOR indefinite item.');
        }

        $val = self::cborReadArg($bin, $offset, $ai);

        return match ($major) {
            0 => $val,
            1 => -1 - $val,
            2, 3 => self::cborReadBytes($bin, $offset, $val),
            4 => self::cborReadArray($bin, $offset, $val, $depth + 1),
            5 => self::cborReadMap($bin, $offset, $val, $depth + 1),
            6 => self::cborDecode($bin, $offset, $depth + 1), // skip semantic tag
            7 => match ($ai) {
                20 => false,
                21 => true,
                22, 23 => null,
                25, 26, 27 => (float)$val,
                default => null,
            },
            default => throw new \RuntimeException('Unknown CBOR major type.'),
        };
    }

    private static function cborReadArg(string $bin, int &$offset, int $ai): int
    {
        if ($ai < 24) {
            return $ai;
        }
        $len = strlen($bin);
        if ($ai === 24) {
            if ($offset + 1 > $len) throw new \RuntimeException('CBOR truncated (1 byte).');
            return ord($bin[$offset++]);
        }
        if ($ai === 25) {
            if ($offset + 2 > $len) throw new \RuntimeException('CBOR truncated (2 bytes).');
            $v = unpack('n', substr($bin, $offset, 2))[1];
            $offset += 2;
            return (int)$v;
        }
        if ($ai === 26) {
            if ($offset + 4 > $len) throw new \RuntimeException('CBOR truncated (4 bytes).');
            $v = unpack('N', substr($bin, $offset, 4))[1];
            $offset += 4;
            return (int)$v;
        }
        if ($ai === 27) {
            if ($offset + 8 > $len) throw new \RuntimeException('CBOR truncated (8 bytes).');
            $v = unpack('J', substr($bin, $offset, 8))[1];
            $offset += 8;
            return (int)$v;
        }
        throw new \RuntimeException('Invalid CBOR additional info.');
    }

    private static function cborReadBytes(string $bin, int &$offset, int $count): string
    {
        if ($count < 0 || $offset + $count > strlen($bin)) {
            throw new \RuntimeException('CBOR byte/text string out of bounds.');
        }
        $slice = substr($bin, $offset, $count);
        $offset += $count;
        return $slice;
    }

    private static function cborReadArray(string $bin, int &$offset, int $count, int $depth): array
    {
        if ($count < 0 || $count > 1000) {
            throw new \RuntimeException('CBOR array size out of bounds.');
        }
        $out = [];
        for ($i = 0; $i < $count; $i++) {
            $out[] = self::cborDecode($bin, $offset, $depth);
        }
        return $out;
    }

    private static function cborReadMap(string $bin, int &$offset, int $count, int $depth): array
    {
        if ($count < 0 || $count > 1000) {
            throw new \RuntimeException('CBOR map size out of bounds.');
        }
        $out = [];
        for ($i = 0; $i < $count; $i++) {
            $k = self::cborDecode($bin, $offset, $depth);
            $v = self::cborDecode($bin, $offset, $depth);
            if (!is_int($k) && !is_string($k)) {
                throw new \RuntimeException('CBOR map key must be integer or string.');
            }
            $out[$k] = $v;
        }
        return $out;
    }

    private static function gc(): void
    {
        $files = @glob(self::challengeDir() . '/webauthn_*.json') ?: [];
        $cutoff = time() - self::CHALLENGE_TTL - 60;
        foreach ($files as $f) {
            $mt = @filemtime($f);
            if ($mt !== false && $mt < $cutoff) {
                @unlink($f);
            }
        }
    }
}
