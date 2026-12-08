<?php
declare(strict_types=1);

namespace App\Auth;

use App\Config;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\SignatureInvalidException;

class JwtService
{
    public static function encode(array $payload): string
    {
        $now = time();
        $claims = array_merge([
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + Config::get('jwt_exp'),
            'iss' => 'dynamic-api',
        ], $payload);

        return JWT::encode($claims, Config::get('jwt_secret'), 'HS256');
    }

    public static function decode(string $token): ?array
    {
        try {
            $decoded = JWT::decode($token, new Key(Config::get('jwt_secret'), 'HS256'));
            return (array) $decoded;
        } catch (ExpiredException | SignatureInvalidException | \UnexpectedValueException | \DomainException $e) {
            return null;
        }
    }
}
