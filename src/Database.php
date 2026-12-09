<?php
declare(strict_types=1);

namespace App;

use MongoDB\Client;
use MongoDB\Database as MongoDatabase;
use MongoDB\Collection;

class Database
{
    private static ?Client $client = null;
    private static ?MongoDatabase $db = null;

    public static function getDb(): MongoDatabase
    {
        if (self::$db === null) {
            $uri = Config::get('mongodb_uri');
            self::$client = new Client($uri, [], [
                'typeMap' => [
                    'root'     => 'array',
                    'document' => 'array',
                    'array'    => 'array',
                ],
            ]);
            self::$db = self::$client->selectDatabase(Config::get('mongodb_db'));
        }
        return self::$db;
    }

    public static function users(): Collection
    {
        return self::getDb()->selectCollection('users');
    }

    public static function projects(): Collection
    {
        return self::getDb()->selectCollection('projects');
    }

    public static function schemas(): Collection
    {
        return self::getDb()->selectCollection('schemas');
    }

    public static function documents(): Collection
    {
        return self::getDb()->selectCollection('documents');
    }

    public static function apiKeys(): Collection
    {
        return self::getDb()->selectCollection('api_keys');
    }

    public static function webhooks(): Collection
    {
        return self::getDb()->selectCollection('webhooks');
    }

    public static function webhookDeliveries(): Collection
    {
        return self::getDb()->selectCollection('webhook_deliveries');
    }

    public static function inviteCodes(): Collection
    {
        return self::getDb()->selectCollection('invite_codes');
    }

    public static function mailLogs(): Collection
    {
        return self::getDb()->selectCollection('mail_logs');
    }

    public static function planRequests(): Collection
    {
        return self::getDb()->selectCollection('plan_requests');
    }

    public static function passkeys(): Collection
    {
        return self::getDb()->selectCollection('passkeys');
    }

    public static function oauthClients(): Collection
    {
        return self::getDb()->selectCollection('oauth_clients');
    }

    public static function oauthCodes(): Collection
    {
        return self::getDb()->selectCollection('oauth_codes');
    }

    public static function oauthTokens(): Collection
    {
        return self::getDb()->selectCollection('oauth_tokens');
    }

    public static function oauthConsents(): Collection
    {
        return self::getDb()->selectCollection('oauth_consents');
    }

    public static function approvals(): Collection
    {
        return self::getDb()->selectCollection('approvals');
    }

    public static function confirmations(): Collection
    {
        return self::getDb()->selectCollection('confirmations');
    }
}
