<?php
declare(strict_types=1);

namespace App\Auth;

use App\Database;
use App\Services\MailerService;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use MongoDB\BSON\UTCDateTime;

/**
 * OpenID Connect (OIDC) RS256 Asymmetric Signing Key & JWKS Manager.
 *
 * - Auto-generates an RSA-2048 keypair once on first use.
 * - Stores the private key encrypted with AES-256-GCM in MongoDB (`settings._id = 'oidc_keys'`)
 *   so multi-container Docker / load-balanced deployments share the exact same signing key.
 * - Exports RFC 7517 JWKS (`/.well-known/jwks.json`) with short local file cache.
 */
class OidcKeyService
{
    private const JWKS_CACHE_TTL = 300;
    private static ?array $memKey = null;

    private static function jwksCacheFile(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir . '/oidc_jwks.json';
    }

    /**
     * Load or initialize the active RSA-2048 signing keypair.
     *
     * @return array{kid: string, private_pem: string, public_pem: string, jwk: array}
     */
    public static function getActiveKey(): array
    {
        if (self::$memKey !== null) {
            return self::$memKey;
        }

        $col = Database::getDb()->selectCollection('settings');
        $doc = $col->findOne(['_id' => 'oidc_keys']);

        if (is_array($doc) && !empty($doc['private_pem_enc']) && !empty($doc['public_pem']) && !empty($doc['kid'])) {
            $privPem = MailerService::decryptSecret((string)$doc['private_pem_enc']);
            if ($privPem !== '') {
                $pubPem = (string)$doc['public_pem'];
                $jwk = is_array($doc['jwk'] ?? null) ? $doc['jwk'] : self::buildJwk($pubPem, (string)$doc['kid']);
                self::$memKey = [
                    'kid'         => (string)$doc['kid'],
                    'private_pem' => $privPem,
                    'public_pem'  => $pubPem,
                    'jwk'         => $jwk,
                ];
                return self::$memKey;
            }
        }

        // Generate fresh RSA-2048 keypair
        $res = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($res === false) {
            throw new \RuntimeException('Failed to generate OIDC RSA keypair.');
        }

        $privPem = '';
        if (!openssl_pkey_export($res, $privPem) || $privPem === '') {
            throw new \RuntimeException('Failed to export OIDC RSA private key.');
        }
        $details = openssl_pkey_get_details($res);
        $pubPem = (string)($details['key'] ?? '');
        if ($pubPem === '') {
            throw new \RuntimeException('Failed to extract OIDC RSA public key.');
        }

        $kid = substr(hash('sha256', $pubPem), 0, 16);
        $jwk = self::buildJwk($pubPem, $kid);

        // Atomic upsert so concurrent boots converge on the exact same keypair
        $col->updateOne(
            ['_id' => 'oidc_keys'],
            ['$setOnInsert' => [
                'kid'             => $kid,
                'private_pem_enc' => MailerService::encryptSecret($privPem),
                'public_pem'      => $pubPem,
                'jwk'             => $jwk,
                'created_at'      => new UTCDateTime(),
            ]],
            ['upsert' => true]
        );

        // Re-read authoritative stored key (in case another process inserted simultaneously)
        $stored = $col->findOne(['_id' => 'oidc_keys']);
        if (is_array($stored) && !empty($stored['private_pem_enc'])) {
            $privPem = MailerService::decryptSecret((string)$stored['private_pem_enc']);
            $pubPem  = (string)$stored['public_pem'];
            $kid     = (string)$stored['kid'];
            $jwk     = is_array($stored['jwk'] ?? null) ? $stored['jwk'] : self::buildJwk($pubPem, $kid);
        }

        @file_put_contents(self::jwksCacheFile(), json_encode(['keys' => [$jwk]]), LOCK_EX);

        self::$memKey = [
            'kid'         => $kid,
            'private_pem' => $privPem,
            'public_pem'  => $pubPem,
            'jwk'         => $jwk,
        ];
        return self::$memKey;
    }

    /**
     * Return public JWKS document (`{ "keys": [ ... ] }`) for `/.well-known/jwks.json`.
     */
    public static function getJwks(): array
    {
        $cacheFile = self::jwksCacheFile();
        if (file_exists($cacheFile)) {
            $mt = @filemtime($cacheFile);
            if ($mt !== false && (time() - $mt) < self::JWKS_CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($cacheFile), true);
                if (is_array($cached) && !empty($cached['keys'])) {
                    return $cached;
                }
            }
        }

        $key = self::getActiveKey();
        $jwks = ['keys' => [$key['jwk']]];
        @file_put_contents($cacheFile, json_encode($jwks), LOCK_EX);
        return $jwks;
    }

    /**
     * Sign an OIDC id_token or OAuth access_token with RS256 and active kid header.
     */
    public static function signJwt(array $claims): string
    {
        $key = self::getActiveKey();
        return JWT::encode($claims, $key['private_pem'], 'RS256', $key['kid']);
    }

    /**
     * Verify an RS256 OAuth/OIDC JWT signed by this Identity Provider.
     */
    public static function verifyJwt(string $token): ?array
    {
        try {
            $key = self::getActiveKey();
            $decoded = JWT::decode($token, new Key($key['public_pem'], 'RS256'));
            return (array)$decoded;
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function buildJwk(string $publicPem, string $kid): array
    {
        $pub = openssl_pkey_get_public($publicPem);
        if ($pub === false) {
            throw new \RuntimeException('Invalid RSA public key PEM.');
        }
        $details = openssl_pkey_get_details($pub);
        $rsa = $details['rsa'] ?? [];
        if (empty($rsa['n']) || empty($rsa['e'])) {
            throw new \RuntimeException('Missing RSA parameters for JWK.');
        }
        return [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => $kid,
            'n'   => WebAuthnService::base64UrlEncode((string)$rsa['n']),
            'e'   => WebAuthnService::base64UrlEncode((string)$rsa['e']),
        ];
    }
}
