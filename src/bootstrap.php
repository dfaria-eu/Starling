<?php
declare(strict_types=1);

// ── Autoloader ──────────────────────────────────────────────
spl_autoload_register(function (string $class): void {
    if (strncmp('App\\', $class, 4) !== 0) return;

    $rel  = substr($class, 4);
    $file = ROOT . '/src/' . str_replace('\\', '/', $rel) . '.php';
    if (is_file($file)) { require_once $file; return; }

    // MiscCtrl.php and ExtrasCtrl.php each contain multiple classes without dedicated files.
    // Load them lazily: try each file and stop as soon as the needed class is defined.
    if (str_starts_with($rel, 'Controllers\\Api\\')) {
        foreach (['MiscCtrl', 'ExtrasCtrl'] as $mf) {
            $path = ROOT . '/src/Controllers/Api/' . $mf . '.php';
            if (is_file($path)) require_once $path;
            if (class_exists('App\\' . $rel, false)) break;
        }
    }
});

// ── Helpers ─────────────────────────────────────────────────
require ROOT . '/src/helpers.php';

// ── Shared-hosting guard rails ──────────────────────────────
$ensurePublicDirDenyRules = static function (): void {
    $rules = <<<HTACCESS
Options -Indexes
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
    Deny from all
</IfModule>

HTACCESS;

    foreach (['config', 'src', 'storage'] as $dirName) {
        $dir = ROOT . '/' . $dirName;
        if (!is_dir($dir)) continue;
        $path = $dir . '/.htaccess';
        if (is_file($path)) continue;
        @file_put_contents($path, $rules, LOCK_EX);
    }
};
$ensurePublicDirDenyRules();

$persistInstallSecurityReport = static function (): void {
    $dir = ROOT . '/storage/runtime';
    if (!is_dir($dir)) @mkdir($dir, 0755, true);
    $path = $dir . '/install_security_report.json';
    if (is_file($path) && (int)@filemtime($path) > time() - 300) {
        return;
    }
    // The report makes several HTTP requests back to this site, with timeouts.
    // Run it after the response has been sent, and mark the file first so that
    // concurrent requests do not all start it: before, the visitor who triggered
    // it could wait half a minute, and parallel runs could lock the database.
    if (is_file($path)) {
        @touch($path);
    } else {
        @file_put_contents($path, '{}', LOCK_EX);
    }
    defer_after_response(static function () use ($path): void {
        @file_put_contents(
            $path,
            json_encode(install_security_report(), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            LOCK_EX
        );
    });
};
$persistInstallSecurityReport();

// ── Auto-create DB schema ────────────────────────────────────
$schemaMarkerPath = static function (): string {
    $dir = ROOT . '/storage/runtime';
    if (!is_dir($dir)) @mkdir($dir, 0755, true);
    return $dir . '/schema_bootstrap_v' . \App\Models\Schema::SCHEMA_VERSION . '.lock';
};
$shouldCheckSchema = static function () use ($schemaMarkerPath): bool {
    if (!is_file(AP_DB_PATH)) return true;
    $marker = $schemaMarkerPath();
    if (!is_file($marker)) return true;
    $lastCheck = (int)@filemtime($marker);
    return $lastCheck < (time() - 300);
};
$schemaCheckedThisRequest = false;
if ($shouldCheckSchema()) {
    \App\Models\Schema::install();
    @file_put_contents($schemaMarkerPath(), now_iso(), LOCK_EX);
    $schemaCheckedThisRequest = true;
}
if ($schemaCheckedThisRequest) {
    defer_after_response(static function (): void {
        \App\Models\QuoteAuthorizationModel::queueMissingOutgoingRequests(50);
    });
}

$writeGeneratedConfig = static function (array $config): bool {
    $path = ROOT . '/storage/config.generated.php';
    $dir = dirname($path);
    if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        return false;
    }
    $php = "<?php\nreturn " . var_export($config, true) . ";\n";
    return @file_put_contents($path, $php, LOCK_EX) !== false;
};

$ensureSecuritySecret = static function () use ($writeGeneratedConfig): void {
    // Older versions fell back to a secret derived from the install path, which
    // anyone who can guess the path can recompute. Replace an empty or derived
    // secret with a random one, re-encrypting stored 2FA secrets with it.
    $predictable = [
        '',
        AP_LEGACY_SECURITY_SECRET,
        hash('sha256', ROOT . '|bootstrap-security-secret'),
    ];
    if (!in_array(AP_SECURITY_SECRET, $predictable, true)) {
        return;
    }
    $generatedPath = ROOT . '/storage/config.generated.php';
    if (!is_file($generatedPath)) {
        return;
    }
    // If storage is read-only, try again only every few minutes.
    if (!throttle_allow('security_secret_rotate', 300)) {
        return;
    }
    $runtimeDir = ROOT . '/storage/runtime';
    if (!is_dir($runtimeDir)) @mkdir($runtimeDir, 0755, true);
    $lock = @fopen($runtimeDir . '/security_secret.lock', 'c');
    if (!$lock || !flock($lock, LOCK_EX)) {
        return;
    }
    try {
        if (function_exists('opcache_invalidate')) @opcache_invalidate($generatedPath, true);
        $config = require $generatedPath;
        if (!is_array($config)) {
            return;
        }
        $current = trim((string)($config['security_secret'] ?? ''));
        if (!in_array($current, $predictable, true)) {
            // Another request replaced it already.
            \App\Models\TwoFactorModel::useSecuritySecret($current);
            return;
        }
        // Until now an empty secret meant the path-derived fallback.
        $old = $current !== '' ? $current : AP_LEGACY_SECURITY_SECRET;
        $new = bin2hex(random_bytes(32));
        $pdo = \App\Models\DB::pdo();
        $pdo->beginTransaction();
        try {
            \App\Models\TwoFactorModel::reencryptAll($old, $new);
            $config['security_secret'] = $new;
            if (!$writeGeneratedConfig($config)) {
                throw new \RuntimeException('Could not write storage/config.generated.php');
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log('Could not replace the predictable security secret: ' . $e->getMessage());
            return;
        }
        if (function_exists('opcache_invalidate')) @opcache_invalidate($generatedPath, true);
        \App\Models\TwoFactorModel::useSecuritySecret($new);
    } finally {
        flock($lock, LOCK_UN);
        fclose($lock);
    }
};

$migrateLegacyConfig = static function (int $userCount) use ($writeGeneratedConfig): void {
    $generatedPath = ROOT . '/storage/config.generated.php';
    if (is_file($generatedPath)) {
        return;
    }

    // Only migrate established installs. Fresh installs should keep using the
    // installer/config flow until the first admin account exists.
    if ($userCount <= 0) {
        return;
    }

    $legacyConfig = [
        'installed'     => true,
        'domain'        => AP_DOMAIN,
        'name'          => AP_NAME,
        'description'   => AP_DESCRIPTION,
        'admin_email'   => AP_ADMIN_EMAIL,
        // Kept as is here; $ensureSecuritySecret replaces it if it is empty or derived.
        'security_secret' => AP_SECURITY_SECRET,
        'base_url'      => AP_BASE_URL,
        'db_path'       => AP_DB_PATH,
        'media_dir'     => AP_MEDIA_DIR,
        'max_upload_mb' => AP_MAX_UPLOAD_MB,
        'trusted_proxies' => [],
        'oauth_token_ttl_days' => 0,
        'open_reg'      => AP_OPEN_REG,
        'post_chars'    => AP_POST_CHARS,
        'home_timeline_max_items' => defined('AP_HOME_TIMELINE_MAX_ITEMS') ? AP_HOME_TIMELINE_MAX_ITEMS : 800,
        'list_timeline_max_items' => defined('AP_LIST_TIMELINE_MAX_ITEMS') ? AP_LIST_TIMELINE_MAX_ITEMS : 800,
        'debug'         => AP_DEBUG,
        'version'       => AP_VERSION,
        'software'      => AP_SOFTWARE,
        'source_url'    => defined('AP_SOURCE_URL') ? AP_SOURCE_URL : AP_BASE_URL,
        'atproto_did'   => defined('AP_ATPROTO_DID') ? AP_ATPROTO_DID : '',
    ];

    if (!$writeGeneratedConfig($legacyConfig)) {
        error_log('Could not auto-migrate legacy config.php values to storage/config.generated.php');
    }
};

$userCount = \App\Models\DB::count('users');
$migrateLegacyConfig($userCount);
$ensureSecuritySecret();

$apAllowInstall = defined('AP_ALLOW_INSTALL') ? (bool)AP_ALLOW_INSTALL : false;
if ($apAllowInstall && $userCount === 0) {
    $requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/';
    if ($requestPath !== '/install' && $requestPath !== '/install/' && !str_starts_with($requestPath, '/api/')) {
        header('Location: /install', true, 302);
        exit;
    }
}

// ── Security headers ─────────────────────────────────────────
if (!headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; form-action 'self'; img-src 'self' data: blob: https:; media-src 'self' data: https: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; connect-src 'self'; font-src 'self' data: https://fonts.gstatic.com; frame-ancestors 'self';");
    if (!AP_DEBUG && is_https_request()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}

// ── Opportunistic async work ────────────────────────────────
// Shared hosting often has no cron/queue worker. Drain a small slice of the
// federation retry queue after ordinary requests so deliveries keep flowing.
// Skip long-lived streaming endpoints to avoid holding an SSE connection open.
$requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?? '/';
if (!str_starts_with($requestPath, '/api/v1/streaming')) {
    defer_after_response(static function (): void {
        $requestDrainBatch = \App\ActivityPub\Delivery::requestDrainBatch();
        if ($requestDrainBatch > 0 && throttle_allow('delivery_retry_queue', 30)) {
            \App\ActivityPub\Delivery::processRetryQueue($requestDrainBatch);
        }
        if (throttle_allow('local_status_expiry', 60)) {
            \App\Models\StatusModel::deleteExpiredLocal(25);
        }
        \App\Models\AdminModel::runAutoMaintenanceIfDue();
    });
}


// ── Error handling ───────────────────────────────────────────
if (!AP_DEBUG) {
    set_error_handler(function (int $errno, string $msg, string $file, int $line): bool {
        error_log("[$errno] $msg in $file:$line");
        return true;
    });
    set_exception_handler(function (\Throwable $e): void {
        error_log($e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
        if (!headers_sent()) {
            json_out(['error' => 'Internal server error'], 500);
        }
        echo json_encode(['error' => 'Internal server error']);
        exit;
    });
}
