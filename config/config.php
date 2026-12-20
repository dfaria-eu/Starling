<?php
declare(strict_types=1);

$starlingDefaults = [
    'installed'     => false,
    'domain'        => 'example.com',
    'name'          => 'Starling',
    'description'   => 'A lightweight ActivityPub server.',
    'admin_email'   => 'admin@example.com',
    'security_secret' => '',
    'base_url'      => 'https://example.com',
    'db_path'       => ROOT . '/storage/db/activitypub.sqlite',
    'media_dir'     => ROOT . '/storage/media',
    'max_upload_mb' => 30,
    'open_reg'      => false,
    'post_chars'    => 10000,
    'home_timeline_max_items' => 800,
    'list_timeline_max_items' => 800,
    'debug'         => false,
    // Server-sent event streams keep one PHP worker busy each (up to 25 s at a
    // time); these caps keep enough workers free for ordinary requests.
    'streaming_max_connections' => 4,
    'streaming_max_per_ip'      => 2,
    'version'       => '0.0.7',
    'software'      => 'starling',
    'source_url'    => 'https://github.com/dfaria-eu/Starling/',
    'atproto_did'   => '',
];

$starlingConfigFile = ROOT . '/storage/config.generated.php';
$starlingLoaded = [];
if (is_file($starlingConfigFile)) {
    $starlingLoaded = require $starlingConfigFile;
    if (!is_array($starlingLoaded)) {
        $starlingLoaded = [];
    }
}

$starlingCfg = array_merge($starlingDefaults, $starlingLoaded);
// The version belongs to the code, not to the instance. Older installs saved it in
// config.generated.php, where it would otherwise hide every later upgrade.
$starlingCfg['version'] = $starlingDefaults['version'];
$starlingBaseUrl = rtrim((string)($starlingCfg['base_url'] ?? ''), '/');
if ($starlingBaseUrl === '') {
    $starlingBaseUrl = 'https://' . $starlingCfg['domain'];
}
$starlingDomain = (string)parse_url($starlingBaseUrl, PHP_URL_HOST);
if ($starlingDomain === '') {
    $starlingDomain = (string)$starlingCfg['domain'];
}
$starlingDescription = trim((string)($starlingCfg['description'] ?? ''));
if ($starlingDescription === '') {
    $starlingDescription = (string)$starlingCfg['name'] . ' is an ActivityPub server.';
}
$starlingSourceUrl = trim((string)($starlingCfg['source_url'] ?? ''));
if ($starlingSourceUrl === '') {
    $starlingSourceUrl = $starlingBaseUrl;
}

define('AP_ALLOW_INSTALL', empty($starlingCfg['installed']));
define('AP_DOMAIN',        $starlingDomain);
define('AP_NAME',          (string)$starlingCfg['name']);
define('AP_DESCRIPTION',   $starlingDescription);
define('AP_ADMIN_EMAIL',   (string)$starlingCfg['admin_email']);
// No predictable fallback: bootstrap.php generates a random secret when none is
// configured. The old fallback is kept only to recognise it and replace it.
define('AP_SECURITY_SECRET', trim((string)($starlingCfg['security_secret'] ?? '')));
define('AP_LEGACY_SECURITY_SECRET', hash('sha256', ROOT . '|' . __FILE__));
define('AP_BASE_URL',      $starlingBaseUrl);

// ROOT is defined automatically by index.php
define('AP_DB_PATH',       (string)$starlingCfg['db_path']);
define('AP_MEDIA_DIR',     (string)$starlingCfg['media_dir']);
define('AP_MEDIA_URL',     AP_BASE_URL . '/media');
define('AP_MAX_UPLOAD_MB', (int)$starlingCfg['max_upload_mb']);

define('AP_OPEN_REG',      (bool)$starlingCfg['open_reg']);  // false = only admins can create accounts
define('AP_POST_CHARS',    (int)$starlingCfg['post_chars']);
define('AP_HOME_TIMELINE_MAX_ITEMS', max(1, (int)$starlingCfg['home_timeline_max_items']));
define('AP_LIST_TIMELINE_MAX_ITEMS', max(1, (int)$starlingCfg['list_timeline_max_items']));
define('AP_DEBUG',         (bool)$starlingCfg['debug']);
define('AP_VERSION',       (string)$starlingCfg['version']);
define('AP_SOFTWARE',      (string)$starlingCfg['software']);

define('AP_SOURCE_URL',    $starlingSourceUrl);
define('AP_ATPROTO_DID',   (string)$starlingCfg['atproto_did']);
define('AP_STREAMING_MAX_CONNECTIONS', max(0, (int)$starlingCfg['streaming_max_connections']));
define('AP_STREAMING_MAX_PER_IP',      max(0, (int)$starlingCfg['streaming_max_per_ip']));
