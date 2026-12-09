<?php
declare(strict_types=1);

/**
 * Idempotent MongoDB index initialization script.
 * Run once after deployment: php scripts/init_indexes.php
 */

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

use App\Config;
use App\Database;

Config::load($root);

echo "Creating MongoDB indexes...\n";

// Users
Database::users()->createIndex(['username' => 1], ['unique' => true]);
Database::users()->createIndex(['username_lower' => 1], ['sparse' => true]);
Database::users()->createIndex(['email' => 1], ['sparse' => true]);

// API Keys
Database::apiKeys()->createIndex(['key_hash' => 1], ['sparse' => true]);
Database::apiKeys()->createIndex(['key' => 1], ['sparse' => true]);
Database::apiKeys()->createIndex(['user_id' => 1, 'created_at' => -1]);

// Schemas (project-scoped + unique public hosted form slug)
// Drop legacy index if needed before creating project-scoped unique index (safe try)
try {
    Database::schemas()->dropIndex('user_id_1_name_1');
} catch (\Throwable $e) {
    // ignore if already replaced or missing
}
Database::schemas()->createIndex(['user_id' => 1, 'project_id' => 1, 'name' => 1], ['unique' => true]);
Database::schemas()->createIndex(['form_slug' => 1], ['unique' => true, 'sparse' => true]);

// Documents (+ Auto-TTL expiration index!)
Database::documents()->createIndex(['user_id' => 1, 'project_id' => 1, 'schema' => 1, 'created_at' => -1]);
Database::documents()->createIndex(['user_id' => 1, 'schema' => 1, 'created_at' => -1]);
Database::documents()->createIndex(['api_key_id' => 1, 'created_at' => -1]);
Database::documents()->createIndex(['expires_at' => 1], ['expireAfterSeconds' => 0, 'sparse' => true]);

// Projects
Database::projects()->createIndex(['user_id' => 1, 'slug' => 1], ['unique' => true]);

// Invite Codes
Database::inviteCodes()->createIndex(['code' => 1], ['unique' => true]);

// Plan Upgrade Requests
Database::planRequests()->createIndex(['user_id' => 1, 'created_at' => -1]);
Database::planRequests()->createIndex(['status' => 1, 'created_at' => -1]);

// Mail Delivery Logs (auto-expire after 30 days)
Database::mailLogs()->createIndex(['created_at' => 1], ['expireAfterSeconds' => 2592000]);

// Webhooks & Deliveries
Database::webhooks()->createIndex(['user_id' => 1, 'enabled' => 1]);
Database::webhookDeliveries()->createIndex(['user_id' => 1, 'created_at' => -1]);
// Auto-expire delivery logs after 30 days (TTL index)
Database::webhookDeliveries()->createIndex(['created_at' => 1], ['expireAfterSeconds' => 2592000]);

// Passkeys (WebAuthn / FIDO2)
Database::passkeys()->createIndex(['credential_id' => 1], ['unique' => true]);
Database::passkeys()->createIndex(['user_id' => 1, 'created_at' => -1]);

// OAuth 2.0 / OIDC SSO
Database::oauthClients()->createIndex(['client_id' => 1], ['unique' => true]);
Database::oauthClients()->createIndex(['user_id' => 1, 'created_at' => -1]);
Database::oauthCodes()->createIndex(['code_hash' => 1], ['unique' => true]);
Database::oauthCodes()->createIndex(['expires_at' => 1], ['expireAfterSeconds' => 0]);
Database::oauthTokens()->createIndex(['token_hash' => 1], ['unique' => true]);
Database::oauthTokens()->createIndex(['user_id' => 1, 'client_id' => 1]);
Database::oauthTokens()->createIndex(['family_id' => 1]);
Database::oauthTokens()->createIndex(['expires_at' => 1], ['expireAfterSeconds' => 0]);
Database::oauthConsents()->createIndex(['user_id' => 1, 'client_id' => 1], ['unique' => true]);

// FIDO2 Step-Up Approval Receipts
Database::approvals()->createIndex(['user_id' => 1, 'approved_at' => -1]);
Database::approvals()->createIndex(['payload_hash' => 1]);

// Decoupled FIDO2 Transaction Confirmations (Out-of-Band Push-to-Sign + Callback PATCH)
Database::confirmations()->createIndex(['confirmation_id' => 1], ['unique' => true]);
Database::confirmations()->createIndex(['user_id' => 1, 'status' => 1, 'created_at' => -1]);
Database::confirmations()->createIndex(['status' => 1, 'expires_at' => 1]);

echo "All MongoDB indexes ensured successfully.\n";
