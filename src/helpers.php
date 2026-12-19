<?php
declare(strict_types=1);

// ── URL helpers ──────────────────────────────────────────────

function ap_url(string $path = ''): string
{
    return AP_BASE_URL . '/' . ltrim($path, '/');
}

function actor_url(string $username): string
{
    return ap_url('users/' . rawurlencode($username));
}

function absolute_url(string $baseUrl, string $maybeRelative): string
{
    $url = trim($maybeRelative);
    if ($url === '') return '';
    if (preg_match('#^https?://#i', $url)) return $url;

    $parts = parse_url($baseUrl);
    $scheme = $parts['scheme'] ?? 'https';
    $host   = $parts['host'] ?? '';
    if ($host === '') return '';

    if (str_starts_with($url, '//')) {
        return $scheme . ':' . $url;
    }

    $port = isset($parts['port']) ? ':' . $parts['port'] : '';
    $origin = $scheme . '://' . $host . $port;

    if (str_starts_with($url, '/')) {
        return $origin . $url;
    }

    $path = $parts['path'] ?? '/';
    $dir  = preg_replace('#/[^/]*$#', '/', $path) ?: '/';
    $full = $dir . $url;

    $segments = [];
    foreach (explode('/', $full) as $segment) {
        if ($segment === '' || $segment === '.') continue;
        if ($segment === '..') {
            array_pop($segments);
            continue;
        }
        $segments[] = $segment;
    }

    return $origin . '/' . implode('/', $segments);
}

/**
 * Convert an IRI-like URL into an ASCII-safe URI for outbound HTTP requests/cache keys.
 * Preserves already-escaped percent sequences and normal query separators.
 */
function normalize_http_url(string $url): string
{
    $url = trim($url);
    if ($url === '' || !preg_match('#^https?://#i', $url)) return $url;

    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['host'])) return $url;

    $scheme = strtolower((string)($parts['scheme'] ?? 'https'));
    $host   = (string)$parts['host'];
    if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $host)) {
        $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        if (is_string($ascii) && $ascii !== '') $host = $ascii;
    }

    $userInfo = '';
    if (isset($parts['user'])) {
        $userInfo = rawurlencode((string)$parts['user']);
        if (isset($parts['pass'])) $userInfo .= ':' . rawurlencode((string)$parts['pass']);
        $userInfo .= '@';
    }

    $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
    $path = (string)($parts['path'] ?? '');
    $path = preg_replace_callback('/(?:%[0-9A-Fa-f]{2}|[^\/%])+/', static function (array $m): string {
        return rawurlencode(rawurldecode($m[0]));
    }, $path) ?? $path;
    if ($path === '') $path = '/';

    $query = '';
    if (array_key_exists('query', $parts)) {
        $pairs = preg_split('/[&;]/', (string)$parts['query']) ?: [];
        $enc = [];
        foreach ($pairs as $pair) {
            if ($pair === '') continue;
            [$k, $v] = array_pad(explode('=', $pair, 2), 2, null);
            $key = rawurlencode(rawurldecode((string)$k));
            if ($v === null) {
                $enc[] = $key;
            } else {
                $enc[] = $key . '=' . rawurlencode(rawurldecode((string)$v));
            }
        }
        $query = $enc ? '?' . implode('&', $enc) : '';
    }

    $fragment = '';
    if (array_key_exists('fragment', $parts)) {
        $fragment = '#' . rawurlencode(rawurldecode((string)$parts['fragment']));
    }

    return $scheme . '://' . $userInfo . $host . $port . $path . $query . $fragment;
}

function is_local(string $domain): bool
{
    return strtolower(trim($domain)) === strtolower(AP_DOMAIN);
}

function is_https_request(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') return true;
    if (strtolower((string)($_SERVER['REQUEST_SCHEME'] ?? '')) === 'https') return true;
    if ((string)($_SERVER['SERVER_PORT'] ?? '') === '443') return true;
    if (forwarded_header_trusted_source()) {
        if (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') return true;
        if (strtolower((string)($_SERVER['HTTP_X_FORWARDED_SSL'] ?? '')) === 'on') return true;
    }
    return false;
}

function request_base_url(): string
{
    $hostHeader = forwarded_header_trusted_source()
        ? ($_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? '')
        : ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? '');
    $host = trim((string)$hostHeader);
    if ($host === '') return AP_BASE_URL;

    if (str_contains($host, ',')) {
        $host = trim(explode(',', $host)[0]);
    }
    $host = preg_replace('/[^A-Za-z0-9\.\-:\[\]]/', '', $host) ?? '';
    if ($host === '') return AP_BASE_URL;

    $scheme = is_https_request() ? 'https' : 'http';
    return $scheme . '://' . $host;
}

function local_media_url_or_fallback(?string $url, string $fallbackPath): string
{
    $fallback = ap_url(ltrim($fallbackPath, '/'));
    $url = trim((string)$url);
    if ($url === '') return $fallback;

    $parts = parse_url($url);
    $host = strtolower((string)($parts['host'] ?? ''));
    $path = (string)($parts['path'] ?? '');
    if ($host !== '' && !is_local($host)) return $url;
    if ($path === '' || !str_starts_with($path, '/media/')) return $url;

    $file = basename($path);
    if ($file === '') return $fallback;
    $diskPath = AP_MEDIA_DIR . '/' . $file;
    return is_file($diskPath) ? $url : $fallback;
}

// ── HTTP responses ───────────────────────────────────────────

function json_out(mixed $data, int $status = 200, string $ct = 'application/json'): never
{
    if (!headers_sent()) {
        http_response_code($status);
        // JSON media types do not define a charset parameter (RFC 8259 / RFC 7033).
        // Some Mastodon iOS code paths have been sensitive to `application/json; charset=utf-8`,
        // so emit the bare media type for maximum client compatibility.
        header('Content-Type: ' . $ct);
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Expose-Headers: Link, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset');
        $rate = $GLOBALS['__rate_limit_headers'] ?? null;
        if (is_array($rate)) {
            header('X-RateLimit-Limit: ' . (int)($rate['limit'] ?? 300));
            header('X-RateLimit-Remaining: ' . max(0, (int)($rate['remaining'] ?? 0)));
            header('X-RateLimit-Reset: ' . gmdate('Y-m-d\TH:i:s.000\Z', (int)($rate['reset'] ?? time())));
        } else {
            // Mastodon-compatible fallback so clients still have self-throttling hints.
            $resetTs = (int)(ceil(time() / 300) * 300);
            header('X-RateLimit-Limit: 300');
            header('X-RateLimit-Remaining: 299');
            header('X-RateLimit-Reset: ' . gmdate('Y-m-d\TH:i:s.000\Z', $resetTs));
        }
    }
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function ap_json_out(mixed $data, int $status = 200): never
{
    json_out($data, $status, 'application/activity+json');
}

function err_out(string $msg, int $status = 400): never
{
    json_out(['error' => $msg], $status);
}

/**
 * Schedule a callable to run after the HTTP response is flushed to the client.
 * Uses fastcgi_finish_request() (LiteSpeed/PHP-FPM) to close the HTTP connection
 * while PHP continues executing — so federation deliveries do not block API latency.
 * The shutdown function runs after exit/json_out(), ensuring the response is already sent.
 */
function defer_after_response(callable $fn): void
{
    static $cbs        = [];
    static $registered = false;
    $cbs[] = $fn;
    if (!$registered) {
        $registered = true;
        register_shutdown_function(static function () use (&$cbs) {
            // Close HTTP connection to the client while PHP keeps running.
            // litespeed_finish_request() = LiteSpeed SAPI (LSAPI) equivalent of fastcgi_finish_request().
            // fastcgi_finish_request()   = PHP-FPM / FastCGI.
            // Without one of these, the fallback flushes output buffers (best-effort; may not
            // disconnect the client on all server configurations).
            if (function_exists('litespeed_finish_request')) {
                litespeed_finish_request();
            } elseif (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            } else {
                ignore_user_abort(true);
                if (PHP_SAPI !== 'cli' && !headers_sent()) {
                    header('Connection: close');
                }
                while (ob_get_level()) ob_end_flush();
                flush();
            }
            foreach ($cbs as $cb) {
                try { $cb(); } catch (\Throwable) {}
            }
        });
    }
}

/**
 * Take one of $slots concurrency slots named $name, without waiting.
 * Returns the open lock handle (keep it for as long as the slot is in use;
 * the lock is released when it is closed or the process ends), or null when
 * every slot is taken. $slots <= 0 means no limit.
 *
 * @return resource|true|null
 */
function concurrency_slot_acquire(string $name, int $slots)
{
    if ($slots <= 0) return true;
    $dir = ROOT . '/storage/runtime/slots';
    if (!is_dir($dir)) @mkdir($dir, 0755, true);
    $base = $dir . '/' . md5($name);
    for ($i = 0; $i < $slots; $i++) {
        $fh = @fopen($base . '-' . $i . '.lock', 'c');
        if (!$fh) return true; // fail open: storage problems must not break the API
        if (flock($fh, LOCK_EX | LOCK_NB)) return $fh;
        fclose($fh);
    }
    return null;
}

/**
 * Cross-request throttle for expensive background work on shared hosting.
 * Returns true when the caller may proceed now, false when it should skip.
 */
function throttle_allow(string $key, int $intervalSeconds): bool
{
    $dir = ROOT . '/storage/runtime';
    if (!is_dir($dir)) @mkdir($dir, 0755, true);
    $path = $dir . '/throttle_' . md5($key) . '.lock';
    $now  = time();

    $fh = @fopen($path, 'c+');
    if (!$fh) return true;
    try {
        if (!flock($fh, LOCK_EX)) return true;
        $raw = stream_get_contents($fh);
        $last = ctype_digit(trim((string)$raw)) ? (int)trim((string)$raw) : 0;
        if ($last > 0 && ($now - $last) < $intervalSeconds) {
            flock($fh, LOCK_UN);
            fclose($fh);
            return false;
        }
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, (string)$now);
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        return true;
    } catch (\Throwable) {
        @fclose($fh);
        return true;
    }
}

function client_ip(): string
{
    $fwd = trim((string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? ''));
    if ($fwd !== '' && forwarded_header_trusted_source()) {
        // Each proxy appends the address it received the request from, so only the
        // right-hand end of the list is trustworthy: the client can put anything at
        // the start. Walk from the right, skip our own proxies, and use the first
        // address that is not one of them.
        $hops = array_reverse(array_map('trim', explode(',', $fwd)));
        $last = '';
        foreach ($hops as $candidate) {
            if (!filter_var($candidate, FILTER_VALIDATE_IP)) break;
            $last = $candidate;
            if (!forwarded_hop_is_proxy($candidate)) {
                return $candidate;
            }
        }
        if ($last !== '') return $last;
    }
    $remote = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : 'unknown';
}

/**
 * A hop in X-Forwarded-For that belongs to our own proxy chain: a configured
 * trusted proxy, or a loopback or private address.
 */
function forwarded_hop_is_proxy(string $ip): bool
{
    if (trusted_proxy_match($ip)) return true;
    return !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
}

function forwarded_header_trusted_source(): bool
{
    $remote = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if (!filter_var($remote, FILTER_VALIDATE_IP)) {
        return false;
    }

    if (trusted_proxy_match($remote)) {
        return true;
    }

    // Local reverse proxies commonly appear as loopback/private addresses.
    return !filter_var($remote, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
}

function trusted_proxy_match(string $ip): bool
{
    foreach (trusted_proxy_ranges() as $range) {
        if (ip_matches_range($ip, $range)) {
            return true;
        }
    }
    return false;
}

function trusted_proxy_ranges(): array
{
    static $ranges = null;
    if ($ranges !== null) {
        return $ranges;
    }

    $cfg = function_exists('generated_config') ? generated_config() : [];
    $raw = $cfg['trusted_proxies'] ?? getenv('STARLING_TRUSTED_PROXIES') ?: [];
    if (is_string($raw)) {
        $raw = preg_split('/[\s,]+/', $raw) ?: [];
    }
    if (!is_array($raw)) {
        $raw = [];
    }

    $ranges = array_values(array_filter(array_map(static fn($v) => trim((string)$v), $raw), static fn($v) => $v !== ''));
    return $ranges;
}

function ip_matches_range(string $ip, string $range): bool
{
    if (str_contains($range, '/')) {
        [$subnet, $bitsRaw] = array_pad(explode('/', $range, 2), 2, '');
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton(trim($subnet));
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin) || !ctype_digit($bitsRaw)) {
            return false;
        }
        $bits = (int)$bitsRaw;
        $maxBits = strlen($ipBin) * 8;
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        $rem = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
            return false;
        }
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($ipBin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask);
    }

    return filter_var($range, FILTER_VALIDATE_IP) && inet_pton($ip) === inet_pton($range);
}

function rate_limit_bucket_path(string $scope): string
{
    $dir = ROOT . '/storage/runtime/ratelimit';
    if (!is_dir($dir)) @mkdir($dir, 0755, true);
    return $dir . '/' . md5($scope) . '.json';
}

function rate_limit_set_headers(int $limit, int $remaining, int $resetTs): void
{
    $GLOBALS['__rate_limit_headers'] = [
        'limit'     => $limit,
        'remaining' => $remaining,
        'reset'     => $resetTs,
    ];
}

function rate_limit_consume(string $scope, int $limit, int $windowSeconds): array
{
    $path = rate_limit_bucket_path($scope);
    $now  = time();
    $fh   = @fopen($path, 'c+');
    if (!$fh) {
        $reset = $now + $windowSeconds;
        rate_limit_set_headers($limit, max(0, $limit - 1), $reset);
        return ['allowed' => true, 'remaining' => max(0, $limit - 1), 'limit' => $limit, 'reset' => $reset];
    }

    try {
        if (!flock($fh, LOCK_EX)) {
            $reset = $now + $windowSeconds;
            rate_limit_set_headers($limit, max(0, $limit - 1), $reset);
            fclose($fh);
            return ['allowed' => true, 'remaining' => max(0, $limit - 1), 'limit' => $limit, 'reset' => $reset];
        }

        $raw  = stream_get_contents($fh);
        $data = json_decode($raw ?: '{}', true);
        $count = (int)($data['count'] ?? 0);
        $reset = (int)($data['reset'] ?? 0);

        if ($reset <= $now) {
            $count = 0;
            $reset = $now + $windowSeconds;
        }

        $allowed = $count < $limit;
        if ($allowed) $count++;
        $remaining = max(0, $limit - $count);

        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode(['count' => $count, 'reset' => $reset], JSON_UNESCAPED_SLASHES));
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);

        rate_limit_set_headers($limit, $remaining, $reset);
        return ['allowed' => $allowed, 'remaining' => $remaining, 'limit' => $limit, 'reset' => $reset];
    } catch (\Throwable) {
        @fclose($fh);
        $reset = $now + $windowSeconds;
        rate_limit_set_headers($limit, max(0, $limit - 1), $reset);
        return ['allowed' => true, 'remaining' => max(0, $limit - 1), 'limit' => $limit, 'reset' => $reset];
    }
}

function rate_limit_enforce(string $scope, int $limit, int $windowSeconds, string $message = 'Rate limit exceeded'): void
{
    $state = rate_limit_consume($scope, $limit, $windowSeconds);
    if (!$state['allowed']) {
        err_out($message, 429);
    }
}

// ── Request helpers ──────────────────────────────────────────

function max_request_body_bytes(): int
{
    $uploadBytes = max(1, (int)(defined('AP_MAX_UPLOAD_MB') ? AP_MAX_UPLOAD_MB : 30)) * 1024 * 1024;
    return max(2 * 1024 * 1024, $uploadBytes + 1024 * 1024);
}

function enforce_request_body_limit(?int $maxBytes = null): void
{
    $maxBytes ??= max_request_body_bytes();
    $len = trim((string)($_SERVER['CONTENT_LENGTH'] ?? ''));
    if ($len !== '' && ctype_digit($len) && (float)$len > $maxBytes) {
        err_out('Payload too large', 413);
    }
}

function raw_input_body(): string
{
    static $raw = null;
    if ($raw !== null) return $raw;

    if (array_key_exists('__request_local_body', $GLOBALS)) {
        $raw = (string) $GLOBALS['__request_local_body'];
        return $raw;
    }

    $raw = (string) file_get_contents('php://input');
    return $raw;
}

function req_body(): array
{
    static $parsed = null;
    if ($parsed !== null) return $parsed;

    $ct     = $_SERVER['CONTENT_TYPE'] ?? '';
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

    // multipart/form-data em PUT/PATCH: PHP não preenche $_POST nem $_FILES automaticamente
    if (in_array($method, ['PATCH', 'PUT'], true) && str_contains($ct, 'multipart/form-data')) {
        enforce_request_body_limit();
        $parsed = [];
        // Extrair boundary
        $flatParts = [];
        if (preg_match('/boundary=(?:"([^"]+)"|([^\s;]+))/i', $ct, $bm)) {
            $boundary = $bm[1] !== '' ? $bm[1] : $bm[2];
            $raw = raw_input_body();
            $parts = preg_split('/--' . preg_quote($boundary, '/') . '(?:--)?/', $raw);
            foreach ($parts as $part) {
                $part = ltrim($part, "\r\n");
                if ($part === '' || $part === '--') continue;
                [$rawHeaders, $body] = array_pad(explode("\r\n\r\n", $part, 2), 2, '');
                if (str_ends_with($body, "\r\n")) {
                    $body = substr($body, 0, -2);
                }
                // Parse headers da part
                $headers = [];
                foreach (explode("\r\n", $rawHeaders) as $hLine) {
                    if (str_contains($hLine, ':')) {
                        [$hk, $hv] = explode(':', $hLine, 2);
                        $headers[strtolower(trim($hk))] = trim($hv);
                    }
                }
                $cd = $headers['content-disposition'] ?? '';
                // Extrair name
                if (!preg_match('/name="([^"]+)"/i', $cd, $nm)) continue;
                $name = $nm[1];
                // Ficheiro?
                if (preg_match('/filename="([^"]*)"/i', $cd, $fm)) {
                    $filename = $fm[1];
                    if ($filename !== '' && $body !== '') {
                        $tmp = tempnam(sys_get_temp_dir(), 'patch_upload_');
                        file_put_contents($tmp, $body);
                        $_FILES[$name] = [
                            'name'     => $filename,
                            'type'     => $headers['content-type'] ?? 'application/octet-stream',
                            'tmp_name' => $tmp,
                            'error'    => UPLOAD_ERR_OK,
                            'size'     => strlen($body),
                        ];
                    }
                } else {
                    $flatParts[] = rawurlencode($name) . '=' . rawurlencode($body);
                }
            }
        }
        // Use parse_str so array notation (fields_attributes[0][name]) becomes nested arrays
        parse_str(implode('&', $flatParts ?? []), $parsed);
        return $parsed;
    }

    // application/x-www-form-urlencoded em PATCH/DELETE/PUT
    // PHP não popula $_POST para DELETE/PUT, por isso é necessário parsear manualmente
    if (in_array($method, ['PATCH', 'DELETE', 'PUT']) && str_contains($ct, 'application/x-www-form-urlencoded')) {
        enforce_request_body_limit();
        $raw = raw_input_body();
        parse_str($raw, $parsed);
        return $parsed;
    }

    // JSON ou POST normal
    if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
        enforce_request_body_limit();
    }
    $raw    = raw_input_body();
    $parsed = $raw !== '' ? (json_decode($raw, true) ?? []) : [];
    // Para DELETE/PUT com JSON: $_POST está vazio, usar apenas o JSON
    // Para POST normal: fazer merge de $_POST com JSON (JSON tem precedência)
    $parsed = array_merge($_POST, $parsed);
    return $parsed;
}

/**
 * Safely convert a value that may be a bool, int, or string ("true"/"false"/"1"/"0") to bool.
 * Needed because multipart/form-data and urlencoded bodies send everything as strings.
 */
function bool_val(mixed $v): bool
{
    if (is_bool($v)) return $v;
    if (is_int($v))  return $v !== 0;
    return filter_var($v, FILTER_VALIDATE_BOOLEAN);
}

function bearer(): ?string
{
    $h = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    if ($h === '') {
        $h = (string)($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
    }
    if ($h === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strcasecmp((string)$name, 'Authorization') === 0) {
                $h = (string)$value;
                break;
            }
        }
    }
    return preg_match('/^Bearer\s+(\S+)$/i', $h, $m) ? $m[1] : null;
}

function generated_config(): array
{
    static $config = null;
    if ($config !== null) return $config;

    $path = ROOT . '/storage/config.generated.php';
    if (!is_file($path)) {
        $config = [];
        return $config;
    }

    $loaded = require $path;
    $config = is_array($loaded) ? $loaded : [];
    return $config;
}

function oauth_token_ttl_days(): int
{
    $cfg = generated_config();
    $raw = $cfg['oauth_token_ttl_days'] ?? 0;
    if (!is_numeric($raw)) return 0;
    return max(0, min(3650, (int)$raw));
}

function oauth_token_is_expired(array $row): bool
{
    $ttlDays = oauth_token_ttl_days();
    if ($ttlDays <= 0) return false;

    $createdAt = trim((string)($row['created_at'] ?? ''));
    if ($createdAt === '') return false;

    $createdTs = strtotime($createdAt);
    if ($createdTs === false) return false;

    return $createdTs < (time() - ($ttlDays * 86400));
}

function authed_user(): ?array
{
    $ctx = auth_context();
    return $ctx['user'] ?? null;
}

function auth_context(): ?array
{
    // Prefer headers and cookies. Keep ?access_token as a compatibility fallback
    // for third-party SSE clients, but the first-party web client should rely on
    // the HttpOnly auth cookie so bearer tokens do not land in access logs.
    $path = (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
    $queryToken = str_starts_with($path, '/api/v1/streaming') ? ($_GET['access_token'] ?? null) : null;
    $tok = bearer() ?? ($_COOKIE['ap_auth'] ?? null) ?? $queryToken ?? null;
    if (!$tok) return null;

    $row = \App\Models\OAuthModel::tokenByValue($tok);
    if (!$row || !$row['user_id']) return null;

    \App\Models\OAuthModel::touchTokenUsage($row);
    $user = \App\Models\UserModel::byId($row['user_id']);
    if (!$user || !empty($user['is_suspended'])) return null;

    return ['token' => $row, 'user' => $user];
}

function token_has_scope(string $granted, string|array|null $required): bool
{
    if ($required === null || $required === [] || $required === '') return true;
    $grantedList = preg_split('/\s+/', trim($granted)) ?: [];
    $grantedList = array_values(array_filter($grantedList, 'strlen'));
    $requiredList = is_array($required) ? $required : [$required];
    foreach ($requiredList as $scope) {
        if (in_array($scope, $grantedList, true)) return true;
    }
    return false;
}

function require_auth(string|array|null $scopes = null): array
{
    $ctx = auth_context();
    if (!$ctx) err_out('Unauthorized', 401);
    if (!token_has_scope((string)($ctx['token']['scopes'] ?? ''), $scopes)) {
        err_out('Forbidden', 403);
    }
    return $ctx['user'];
}

// ── String / content helpers ─────────────────────────────────

function uuid(): string
{
    $b = random_bytes(16);
    $b[6] = chr(ord($b[6]) & 0x0f | 0x40);
    $b[8] = chr(ord($b[8]) & 0x3f | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
}

/**
 * Generate a Mastodon-compatible snowflake ID.
 * Format: (ms_since_epoch << 16) | sequence
 * Epoch: 2010-01-01T00:00:00Z (same as Mastodon) = 1262304000000 ms
 * IDs are monotonically increasing strings — newer post = larger ID.
 * Required by Mastodon clients (Ivory, IceCubes, etc.) for cursor-based
 * position tracking and timeline ordering.
 */
function flake_id(): string
{
    static $lastMs = 0;
    static $seq    = 0;
    static $worker = null;

    if ($worker === null) {
        $scope = (defined('ROOT') ? (string)ROOT : getcwd()) . '|' . getmypid();
        $worker = crc32($scope) & 0x3F; // 6-bit worker id, stable per process/workspace
    }

    $ms = (int)(microtime(true) * 1000);
    if ($ms === $lastMs) {
        $seq = ($seq + 1) & 0x3FF; // 10-bit per-millisecond sequence
    } else {
        $seq    = 0;
        $lastMs = $ms;
    }

    // 64-bit safe: timestamp ms + 6-bit worker + 10-bit sequence
    $id = (($ms - 1262304000000) << 16) | ($worker << 10) | $seq;
    return (string)$id;
}

function flake_id_at(?string $ts, int $seq = 0): string
{
    if (!$ts) return flake_id();
    static $worker = null;
    if ($worker === null) {
        $scope = (defined('ROOT') ? (string)ROOT : getcwd()) . '|' . getmypid();
        $worker = crc32($scope) & 0x3F;
    }
    try {
        $dt = new DateTimeImmutable($ts);
        $ms = ((int)$dt->format('U')) * 1000 + (int)$dt->format('v');
    } catch (Throwable) {
        return flake_id();
    }
    $seq = max(0, min(0x3FF, $seq));
    $id = (($ms - 1262304000000) << 16) | ($worker << 10) | $seq;
    return (string)$id;
}


// Normaliza qualquer timestamp ISO para formato UTC com milissegundos (ex: "2024-01-15T12:00:00.000Z")
// Clientes iOS (Ivory, IceCubes, Mastodon iOS) usam DateFormatter com ".SSS" obrigatório.
function iso_z(?string $ts): ?string
{
    if (!$ts) return null;
    $ts = trim($ts);

    // Fast path: already valid UTC ISO without milliseconds
    if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $ts)) {
        return substr($ts, 0, -1) . '.000Z';
    }

    // Already has milliseconds/offset? Normalize through DateTimeImmutable.
    try {
        $dt = new \DateTimeImmutable($ts);
        return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.000\Z');
    } catch (\Throwable) {
        // Some remote software emits space-separated timestamps; strtotime handles many of them.
        $unix = strtotime($ts);
        if ($unix === false) return null;
        return gmdate('Y-m-d\TH:i:s.000\Z', $unix);
    }
}

function flake_iso(?string $id): ?string
{
    if (!is_string($id) || $id === '' || !ctype_digit($id)) return null;
    try {
        $raw = (int)$id;
        if ($raw <= 0) return null;
        $ms = ($raw >> 16) + 1262304000000;
        if ($ms <= 1262304000000) return null;
        return gmdate('Y-m-d\TH:i:s.000\Z', (int)($ms / 1000));
    } catch (\Throwable) {
        return null;
    }
}

function install_security_report(): array
{
    $checks = [];
    $serverSoftware = strtolower((string)($_SERVER['SERVER_SOFTWARE'] ?? ''));
    $apacheLike = str_contains($serverSoftware, 'apache') || str_contains($serverSoftware, 'litespeed');
    $baseUrl = rtrim((string)(generated_config()['base_url'] ?? AP_BASE_URL), '/');

    $targets = [
        ['code' => 'db_file', 'label' => 'SQLite database', 'path' => '/storage/db/activitypub.sqlite'],
        ['code' => 'generated_config', 'label' => 'Generated config', 'path' => '/storage/config.generated.php'],
        ['code' => 'config_php', 'label' => 'config/config.php', 'path' => '/config/config.php'],
        ['code' => 'bootstrap_php', 'label' => 'src/bootstrap.php', 'path' => '/src/bootstrap.php'],
    ];

    foreach ($targets as $target) {
        $probe = install_security_probe($baseUrl . $target['path']);
        $checks[] = [
            'code' => $target['code'],
            'label' => $target['label'],
            'path' => $target['path'],
            'status' => $probe['status'],
            'result' => $probe['result'],
            'message' => $probe['message'],
            'url' => $baseUrl . $target['path'],
        ];
    }

    return [
        'ok' => !array_filter($checks, static fn (array $check): bool => $check['result'] !== 'blocked'),
        'checks' => $checks,
        'notes' => [
            'This installation relies on web-server rules to protect sensitive paths.',
            $apacheLike
                ? 'Apache/LiteSpeed-style protection appears expected for this deployment.'
                : '.htaccess may be ignored on this server stack; rely on direct HTTP checks instead.',
        ],
    ];
}

/** Largest response body accepted from another server (JSON documents, HTML pages). */
const REMOTE_RESPONSE_MAX_BYTES = 2 * 1024 * 1024;

/**
 * cURL options that abort a transfer once the response body passes $maxBytes,
 * so a hostile or broken server cannot make a request use unbounded memory.
 * The transfer then fails with CURLE_ABORTED_BY_CALLBACK or CURLE_FILESIZE_EXCEEDED.
 */
function curl_size_limit_options(int $maxBytes = REMOTE_RESPONSE_MAX_BYTES): array
{
    return [
        CURLOPT_MAXFILESIZE      => $maxBytes,
        CURLOPT_NOPROGRESS       => false,
        CURLOPT_XFERINFOFUNCTION => static fn($ch, $dlTotal, $dlNow, $ulTotal, $ulNow): int
            => ($dlNow > $maxBytes || $dlTotal > $maxBytes) ? 1 : 0,
    ];
}

/** True when a cURL error number means the size limit above stopped the transfer. */
function curl_errno_is_size_limit(int $errno): bool
{
    return $errno === 42 || $errno === 63;
}

/**
 * A CURLOPT_WRITEFUNCTION that keeps the first $keepBytes of the body in $buffer
 * and discards the rest without failing the transfer. For requests where only
 * the status matters and the body is kept for logs (deliveries).
 */
function curl_capped_writer(string &$buffer, int $keepBytes = 65536): \Closure
{
    return static function ($ch, string $chunk) use (&$buffer, $keepBytes): int {
        $room = $keepBytes - strlen($buffer);
        if ($room > 0) $buffer .= substr($chunk, 0, $room);
        return strlen($chunk);
    };
}

function install_security_probe(string $url): array
{
    if (!function_exists('curl_init')) {
        return [
            'status' => null,
            'result' => 'unknown',
            'message' => 'cURL is not available, so the live HTTP check could not run.',
        ];
    }

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_NOBODY => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_USERAGENT => 'Starling-Install-Check/1.0',
    ]);
    curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = trim((string)curl_error($ch));
    curl_close($ch);

    if ($error !== '') {
        return [
            'status' => null,
            'result' => 'unknown',
            'message' => 'HTTP probe failed: ' . $error,
        ];
    }

    if (in_array($status, [403, 404], true)) {
        return [
            'status' => $status,
            'result' => 'blocked',
            'message' => 'Direct HTTP access is blocked.',
        ];
    }

    if ($status >= 200 && $status < 300) {
        return [
            'status' => $status,
            'result' => 'exposed',
            'message' => 'Direct HTTP access is allowed.',
        ];
    }

    return [
        'status' => $status,
        'result' => 'unclear',
        'message' => 'HTTP access returned an unexpected status and should be reviewed.',
    ];
}

function runtime_health_report(bool $includeDetails = true): array
{
    $runtimeDir = ROOT . '/storage/runtime';
    $mediaDir   = AP_MEDIA_DIR;
    $dbExists   = is_file(AP_DB_PATH);
    $dbWritable = ($dbExists && is_writable(AP_DB_PATH)) || (!$dbExists && is_writable(dirname(AP_DB_PATH)));
    $runtimeWritable = is_dir($runtimeDir) ? is_writable($runtimeDir) : is_writable(dirname($runtimeDir));
    $mediaWritable   = is_dir($mediaDir) ? is_writable($mediaDir) : is_writable(dirname($mediaDir));
    $generatedExists = is_file(ROOT . '/storage/config.generated.php');
    $install = install_security_report();

    $deliveryDue = null;
    $deliveryTotal = null;
    $tableExists = \App\Models\DB::one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='delivery_queue' LIMIT 1");
    if ($tableExists) {
        $deliveryTotal = (int)(\App\Models\DB::one('SELECT COUNT(*) c FROM delivery_queue')['c'] ?? 0);
        $deliveryDue = (int)(\App\Models\DB::one(
            "SELECT COUNT(*) c FROM delivery_queue
             WHERE next_retry_at <= ? AND attempts < 8",
            [now_iso()]
        )['c'] ?? 0);
    }

    $report = [
        'ok' => $dbWritable && $runtimeWritable && $mediaWritable,
        'checks' => [
            'db_exists' => $dbExists,
            'db_writable' => $dbWritable,
            'runtime_writable' => $runtimeWritable,
            'media_writable' => $mediaWritable,
            'generated_config_present' => $generatedExists,
            'auto_maintenance_enabled' => \App\Models\AdminModel::isAutoMaintenanceEnabled(),
            'dns_php_available' => function_exists('dns_get_record'),
            'curl_available' => function_exists('curl_init'),
        ],
        'warnings' => [],
        'install_checks' => $install['checks'],
    ];

    if ($includeDetails) {
        $report['details'] = [
            'db_path' => AP_DB_PATH,
            'db_size_bytes' => $dbExists ? (int)(filesize(AP_DB_PATH) ?: 0) : 0,
            'runtime_dir' => $runtimeDir,
            'media_dir' => $mediaDir,
            'delivery_queue_total' => $deliveryTotal,
            'delivery_queue_due' => $deliveryDue,
            'oauth_token_ttl_days' => oauth_token_ttl_days(),
        ];
    }

    return $report;
}

function best_iso_timestamp(?string $primary, ?string $secondary = null, ?string $flakeId = null): string
{
    $flake = flake_iso($flakeId);
    $flakeTs = $flake !== null ? strtotime($flake) : false;

    foreach ([$primary, $secondary] as $candidate) {
        $iso = iso_z($candidate);
        if ($iso === null) continue;

        $ts = strtotime($iso);
        if ($ts !== false && $flakeTs !== false && $ts > $flakeTs + 300) {
            return $flake;
        }
        if ($ts !== false && $ts > time() + 300) {
            if ($flake !== null) return $flake;
            continue;
        }

        return $iso;
    }

    return $flake ?? now_iso();
}

function now_iso(): string
{
    return gmdate('Y-m-d\TH:i:s') . '.000Z';
}

function safe_str(string $s, int $max = 500): string
{
    return mb_substr(strip_tags($s), 0, $max);
}

/**
 * Convert HTML (e.g. from a remote AP actor summary) to clean plain text,
 * preserving paragraph and line-break structure as newlines.
 * The result can then be passed to text_to_html() for consistent rendering.
 */
function html_to_plain(string $html): string
{
    if ($html === '') return '';
    // Block-level breaks → newlines
    $text = preg_replace('~<br\s*/?>~i', "\n", $html);
    $text = preg_replace('~</p>~i', "\n\n", $text);
    $text = strip_tags($text);
    // Decode HTML entities so text_to_html() re-encodes cleanly (prevents double-encoding)
    $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    // Normalise whitespace
    $text = preg_replace('/\n{3,}/', "\n\n", trim($text));
    return $text;
}

function html_to_local_markup(string $html): string
{
    $trimmed = trim($html);
    if ($trimmed === '') return '';
    if ($trimmed === strip_tags($trimmed)) return html_to_plain($trimmed);
    if (!class_exists(\DOMDocument::class)) return html_to_plain($trimmed);

    $doc = new \DOMDocument();
    $wrapped = '<!DOCTYPE html><html><body>' . $trimmed . '</body></html>';
    if (!@$doc->loadHTML($wrapped, LIBXML_NOWARNING | LIBXML_NOERROR)) {
        return html_to_plain($trimmed);
    }

    $renderBlockChildren = null;

    $renderInline = static function (\DOMNode $node) use (&$renderInline): string {
        if ($node instanceof \DOMText) {
            return html_entity_decode($node->nodeValue ?? '', ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
        if (!$node instanceof \DOMElement) {
            $out = '';
            foreach ($node->childNodes as $child) $out .= $renderInline($child);
            return $out;
        }

        $tag = strtolower($node->tagName);
        if ($tag === 'a') {
            $href = trim((string)$node->getAttribute('href'));
            if ($href !== '') return $href;
        }
        $children = '';
        foreach ($node->childNodes as $child) $children .= $renderInline($child);

        return match ($tag) {
            'strong', 'b' => '**' . $children . '**',
            'em', 'i'     => '*' . $children . '*',
            'u'           => '++' . $children . '++',
            'del', 's', 'strike' => '~~' . $children . '~~',
            'code'        => '`' . str_replace('`', '', $children) . '`',
            'br'          => "\n",
            default       => $children,
        };
    };

    $renderBlock = static function (\DOMNode $node) use (&$renderBlock, &$renderBlockChildren, $renderInline): string {
        if ($node instanceof \DOMText) {
            return html_entity_decode($node->nodeValue ?? '', ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
        if (!$node instanceof \DOMElement) {
            $out = '';
            foreach ($node->childNodes as $child) $out .= $renderBlock($child);
            return $out;
        }

        $tag = strtolower($node->tagName);

        if (in_array($tag, ['ul', 'ol'], true)) {
            $items = [];
            $idx = 1;
            foreach ($node->childNodes as $child) {
                if (!$child instanceof \DOMElement || strtolower($child->tagName) !== 'li') continue;
                $item = trim($renderBlock($child));
                if ($item === '') continue;
                $prefix = $tag === 'ol' ? ($idx++ . '. ') : '- ';
                $item = preg_replace("/\n+/", "\n", $item);
                $item = preg_replace('/\n/', "\n  ", $item);
                $items[] = $prefix . $item;
            }
            return implode("\n", $items) . "\n\n";
        }

        if ($tag === 'blockquote') {
            $inner = trim($renderBlockChildren($node, $renderBlock));
            if ($inner === '') return '';
            $quoted = implode("\n", array_map(
                static fn(string $line): string => $line === '' ? '>' : '> ' . $line,
                preg_split("/\r\n|\r|\n/", $inner) ?: []
            ));
            return $quoted . "\n\n";
        }

        if ($tag === 'pre') {
            $text = trim(html_entity_decode($node->textContent ?? '', ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            return ($text !== '' ? $text : '') . ($text !== '' ? "\n\n" : '');
        }

        if ($tag === 'p') {
            return trim($renderInline($node)) . "\n\n";
        }

        if (in_array($tag, ['div', 'section', 'article'], true)) {
            return trim($renderBlockChildren($node, $renderBlock)) . "\n\n";
        }

        if ($tag === 'li') {
            return trim($renderInline($node));
        }

        return $renderBlockChildren($node, $renderBlock);
    };

    $renderBlockChildren = static function (\DOMNode $node, callable $renderer): string {
        $out = '';
        foreach ($node->childNodes as $child) $out .= $renderer($child);
        return $out;
    };

    $body = $doc->getElementsByTagName('body')->item(0);
    if (!$body) return html_to_plain($trimmed);

    $out = '';
    foreach ($body->childNodes as $child) $out .= $renderBlock($child);
    $out = html_entity_decode($out, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    $out = preg_replace("/[ \t]+\n/", "\n", $out);
    $out = preg_replace("/\n{3,}/", "\n\n", trim($out));
    return $out;
}

function local_markup_uses_rich_formatting(string $text): bool
{
    return (bool)preg_match(
        '/(\*\*.+?\*\*|~~.+?~~|\+\+.+?\+\+|`[^`]+`|(^|\n)>\s|(^|\n)(?:[-*]\s|\d+\.\s)|(^|\W)(?:\*[^*\n]+\*|_[^_\n]+_)(?=$|\W))/s',
        $text
    );
}

function site_favicon_url(): string
{
    return 'data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22%3E%3Ctext x=%2250%25%22 y=%2252%25%22 text-anchor=%22middle%22 dominant-baseline=%22middle%22 font-size=%2244%22 font-family=%22Arial,sans-serif%22%3E%E2%8B%B0%E2%8B%B1%3C/text%3E%3C/svg%3E';
}

function text_to_html_linkify_inline(string $text): string
{
    // Placeholder delimiters (Unicode private use) cannot come from the user.
    $text = str_replace(["\u{E000}", "\u{E001}"], '', $text);
    $s = htmlspecialchars($text, ENT_COMPAT | ENT_HTML5, 'UTF-8');
    // URLs are turned into links first and set aside, so that markup, mentions
    // and hashtags never run inside them (an "_" or "@name" in a URL used to
    // break the link). Trailing punctuation stays outside the link.
    // Limit URL match to 2048 chars to prevent regex backtracking on crafted long strings.
    $links = [];
    $s = preg_replace_callback(
        '~(?<!["\'])https?://[^\s<>"\')\]]{1,2048}~',
        static function (array $m) use (&$links): string {
            $url = $m[0];
            $tail = '';
            if (preg_match('/(?:[.,;:!?*_~]|&[a-z]+;)+$/i', $url, $t)) {
                $url  = substr($url, 0, -strlen($t[0]));
                $tail = $t[0];
            }
            if (!preg_match('~^https?://[^/?#]~', $url)) return $m[0];
            $links[] = '<a href="' . $url . '" rel="nofollow noopener noreferrer" target="_blank">' . $url . '</a>';
            return "\u{E000}" . (count($links) - 1) . "\u{E001}" . $tail;
        },
        $s
    );
    // Minimal local markup subset.
    $s = preg_replace('/(?<!\*)\*\*([^\n*](?:.*?[^\n*])?)\*\*(?!\*)/u', '<strong>$1</strong>', $s);
    $s = preg_replace('/(?<!~)~~([^\n~](?:.*?[^\n~])?)~~(?!~)/u', '<del>$1</del>', $s);
    $s = preg_replace('/(?<!\+)\\+\\+([^\n+](?:.*?[^\n+])?)\\+\\+(?!\+)/u', '<u>$1</u>', $s);
    $s = preg_replace('/(?<!\w)_([^_\n]+)_(?!\w)/u', '<em>$1</em>', $s);
    $s = preg_replace('/(?<!\*)\*([^\n*]+)\*(?!\*)/u', '<em>$1</em>', $s);
    $s = preg_replace('/(?<!`)`([^`\n]+)`(?!`)/u', '<code>$1</code>', $s);
    // mentions
    $s = preg_replace_callback(
        '/(?<![\/\w])@([A-Za-z0-9_][A-Za-z0-9_.-]*)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])/u',
        static function (array $m): string {
            $username = $m[1];
            $domain   = strtolower($m[2]);
            $href     = "https://{$domain}/users/{$username}";
            if (class_exists(\App\Models\DB::class)) {
                $ra = \App\Models\DB::one('SELECT id FROM remote_actors WHERE username=? AND domain=?', [$username, $domain]);
                if ($ra && !empty($ra['id'])) $href = $ra['id'];
            }
            return '<a href="' . htmlspecialchars($href, ENT_QUOTES | ENT_HTML5, 'UTF-8')
                . '" class="u-url mention">@<span>' . htmlspecialchars($username, ENT_COMPAT | ENT_HTML5, 'UTF-8')
                . '</span></a>';
        },
        $s
    );
    // local mentions
    $s = preg_replace(
        '/(?<![\/\w])@(\w+)(?!@)(?=\s|$|[^\w])/',
        '<a href="' . AP_BASE_URL . '/users/$1" class="u-url mention">@<span>$1</span></a>',
        $s
    );
    // hashtags — avoid matching URL fragments like #section or mid-word #tokens
    $s = preg_replace_callback(
        '/(?<![\p{L}\p{N}_\/:&?=%.\-])#([\p{L}\p{N}_]+)/u',
        static function (array $m): string {
            $tag = $m[1];
            return '<a href="' . AP_BASE_URL . '/tags/' . rawurlencode($tag) . '" class="mention hashtag" rel="tag">#<span>'
                . htmlspecialchars($tag, ENT_COMPAT | ENT_HTML5, 'UTF-8') . '</span></a>';
        },
        $s
    );
    if ($links) {
        $s = preg_replace_callback('/\x{E000}(\d+)\x{E001}/u', static fn(array $m): string => $links[(int)$m[1]] ?? '', $s);
    }
    return $s;
}

function text_to_html_render_blocks(string $text, int $depth = 0): string
{
    if ($text === '') return '';
    if ($depth > 2) {
        return '<p>' . str_replace("\n", '<br>', text_to_html_linkify_inline($text)) . '</p>';
    }

    $lines = preg_split("/\r\n|\r|\n/", $text) ?: [];
    $html = [];
    $count = count($lines);

    for ($i = 0; $i < $count;) {
        $line = $lines[$i];
        if (trim($line) === '') {
            $i++;
            continue;
        }

        if (preg_match('/^\s*>\s?(.*)$/', $line, $m)) {
            $quoteLines = [$m[1]];
            $i++;
            while ($i < $count) {
                if (trim($lines[$i]) === '') {
                    $quoteLines[] = '';
                    $i++;
                    continue;
                }
                if (!preg_match('/^\s*>\s?(.*)$/', $lines[$i], $qm)) break;
                $quoteLines[] = $qm[1];
                $i++;
            }
            $html[] = '<blockquote>' . text_to_html_render_blocks(implode("\n", $quoteLines), $depth + 1) . '</blockquote>';
            continue;
        }

        if (preg_match('/^\s*(\d+)\.\s+(.+)$/', $line, $m) || preg_match('/^\s*([*-])\s+(.+)$/', $line, $m)) {
            $ordered = is_numeric($m[1]);
            $items = [$m[2]];
            $i++;
            while ($i < $count) {
                if ($ordered && preg_match('/^\s*\d+\.\s+(.+)$/', $lines[$i], $lm)) {
                    $items[] = $lm[1];
                    $i++;
                    continue;
                }
                if (!$ordered && preg_match('/^\s*[*-]\s+(.+)$/', $lines[$i], $lm)) {
                    $items[] = $lm[1];
                    $i++;
                    continue;
                }
                break;
            }
            $tag = $ordered ? 'ol' : 'ul';
            $html[] = '<' . $tag . '>' . implode('', array_map(
                static fn(string $item): string => '<li>' . str_replace("\n", '<br>', text_to_html_linkify_inline(trim($item))) . '</li>',
                $items
            )) . '</' . $tag . '>';
            continue;
        }

        $paragraphLines = [$line];
        $i++;
        while ($i < $count) {
            if (trim($lines[$i]) === '') break;
            if (preg_match('/^\s*>\s?/', $lines[$i])) break;
            if (preg_match('/^\s*(?:\d+\.\s+|[*-]\s+)/', $lines[$i])) break;
            $paragraphLines[] = $lines[$i];
            $i++;
        }
        $html[] = '<p>' . str_replace("\n", '<br>', text_to_html_linkify_inline(implode("\n", $paragraphLines))) . '</p>';
    }

    return implode('', $html);
}

function text_to_html(string $text): string
{
    if ($text === '') return '';
    // Split on blank lines → separate <p> elements (like Mastodon); single newline → <br>
    return text_to_html_render_blocks($text);
}

/**
 * The text with URLs blanked out, so that an "@name" or "#tag" inside a link
 * is not taken for a mention or a hashtag (matches text_to_html_linkify_inline()).
 */
function text_without_urls(string $text): string
{
    return preg_replace('~https?://[^\s<>"\')\]]{1,2048}~', ' ', $text) ?? $text;
}

function extract_mentions(string $text): array
{
    $text = text_without_urls($text);
    $out = [];
    $remoteSpans = [];
    // remote @user@domain
    if (preg_match_all('/(?<![\/\w])@([A-Za-z0-9_][A-Za-z0-9_.-]*)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])/u', $text, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $r) {
            $full = $r[0][0];
            $pos  = $r[0][1];
            $remoteSpans[] = [$pos, $pos + strlen($full)];
            $out[] = ['username' => $r[1][0], 'domain' => strtolower($r[2][0]), 'remote' => true];
        }
    }
    // local @user — ignore the username portion of a remote @user@domain mention
    if (preg_match_all('/(?<![\/\w])@([A-Za-z0-9_]+)/u', $text, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $r) {
            $full = $r[0][0];
            $pos  = $r[0][1];
            $end  = $pos + strlen($full);
            $insideRemote = false;
            foreach ($remoteSpans as [$start, $stop]) {
                if ($pos >= $start && $end <= $stop) {
                    $insideRemote = true;
                    break;
                }
            }
            if ($insideRemote) continue;
            $out[] = ['username' => $r[1][0], 'domain' => AP_DOMAIN, 'remote' => false];
        }
    }
    return $out;
}

function extract_tags(string $text): array
{
    preg_match_all('/(?<![\p{L}\p{N}_\/:&?=%.\-])#([\p{L}\p{N}_]+)/u', text_without_urls($text), $m);
    return array_unique(array_map(static fn($t) => mb_strtolower($t, 'UTF-8'), $m[1] ?? []));
}

function get_request_headers(): array
{
    $h = [];
    foreach ($_SERVER as $k => $v) {
        if (str_starts_with($k, 'HTTP_')) {
            $h[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
        }
    }
    if (isset($_SERVER['CONTENT_TYPE']))   $h['content-type']   = $_SERVER['CONTENT_TYPE'];
    if (isset($_SERVER['CONTENT_LENGTH'])) $h['content-length'] = $_SERVER['CONTENT_LENGTH'];

    // LiteSpeed / proxies podem remover Signature e Authorization antes de chegarem ao PHP.
    // Tentar recuperá-los de locais alternativos onde o RewriteRule os pode ter preservado.
    if (empty($h['signature'])) {
        // Via getallheaders() se disponível (Apache/LiteSpeed com mod_php)
        if (function_exists('getallheaders')) {
            foreach (getallheaders() as $name => $val) {
                $lower = strtolower($name);
                if ($lower === 'signature' || $lower === 'authorization') {
                    $h[$lower] = $val;
                }
            }
        }
        // Via variável de ambiente definida pelo .htaccess RewriteRule
        if (empty($h['signature']) && !empty($_SERVER['HTTP_SIGNATURE'])) {
            $h['signature'] = $_SERVER['HTTP_SIGNATURE'];
        }
        if (empty($h['signature']) && !empty($_SERVER['REDIRECT_HTTP_SIGNATURE'])) {
            $h['signature'] = $_SERVER['REDIRECT_HTTP_SIGNATURE'];
        }
    }
    if (empty($h['authorization'])) {
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
            $h['authorization'] = $_SERVER['HTTP_AUTHORIZATION'];
        } elseif (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $h['authorization'] = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }
    }

    return $h;
}

/**
 * Ensure a string is safe HTML for display.
 * For remote posts that already contain HTML: strip dangerous tags but preserve structure.
 * For strings that are plain text (no tags): wrap in <p>.
 */
function ensure_html(string $content): string
{
    if ($content === '') return '';
    // If content already contains HTML tags, sanitise and return as-is
    if ($content !== strip_tags($content)) {
        return sanitize_remote_html($content);
    }
    // Plain text: convert to HTML without escaping apostrophes
    $s = htmlspecialchars($content, ENT_COMPAT | ENT_HTML5, 'UTF-8');
    // Convert bare URLs to links (2048 char limit prevents regex backtracking)
    $s = preg_replace(
        '~(?<!["\'])https?://[^\s<>"\')\]]{1,2048}~',
        '<a href="$0" rel="nofollow noopener noreferrer" target="_blank">$0</a>',
        $s
    );
    // Split on blank lines → separate <p> elements; single newline → <br>
    $paragraphs = array_values(array_filter(array_map('trim', preg_split('/\n{2,}/', $s))));
    if (!$paragraphs) return '';
    return implode('', array_map(fn($p) => '<p>' . str_replace("\n", '<br>', $p) . '</p>', $paragraphs));
}

/**
 * Sanitise HTML received from remote servers with an allow-list.
 *
 * The HTML is parsed into a DOM, so attribute tricks that defeat regular
 * expressions (attributes written without whitespace between them, unusual
 * quoting, entities) cannot smuggle event handlers or other attributes
 * through. Only the tags and attributes listed here survive; every other
 * element is unwrapped (its text is kept), and the content of script-like
 * elements is dropped entirely.
 */
function sanitize_remote_html(string $content): string
{
    $allowedTags = ['p', 'br', 'a', 'strong', 'em', 'u', 'del', 'code', 'pre', 'ul', 'ol', 'li', 'blockquote', 'span'];
    $dropWithContent = ['script', 'style', 'template', 'iframe', 'frame', 'frameset', 'object', 'embed',
        'noscript', 'noembed', 'noframes', 'textarea', 'title', 'head', 'svg', 'math', 'select', 'option', 'xmp', 'plaintext'];

    if (!class_exists(\DOMDocument::class)) {
        // Without the DOM extension, fall back to plain text: safe, if less pretty.
        $text = html_entity_decode(strip_tags($content), ENT_QUOTES | ENT_HTML5, 'UTF-8');
        return '<p>' . nl2br(htmlspecialchars(trim($text), ENT_COMPAT | ENT_HTML5, 'UTF-8'), false) . '</p>';
    }

    $doc = new \DOMDocument();
    // The XML declaration makes libxml read the input as UTF-8. The body is
    // used as the root, so a stray closing tag in the content cannot end it early.
    $content = preg_replace('~</?(?:html|head|body)\b[^>]*>~i', '', $content) ?? '';
    $wrapped = '<?xml encoding="UTF-8"?><!DOCTYPE html><html><head></head><body>' . $content . '</body></html>';
    if (!@$doc->loadHTML($wrapped, LIBXML_NONET | LIBXML_NOWARNING | LIBXML_NOERROR)) {
        return '';
    }
    $root = $doc->getElementsByTagName('body')->item(0);
    if (!$root instanceof \DOMElement) return '';

    // Microformat and Mastodon presentation classes only; anything else could
    // be used to mimic the interface of this site.
    $safeClass = static function (string $value): string {
        $keep = [];
        foreach (preg_split('/\s+/', trim($value)) ?: [] as $token) {
            if (preg_match('/^(?:h|p|u|dt|e)-[a-z0-9-]+$/i', $token)
                || in_array($token, ['mention', 'hashtag', 'ellipsis', 'invisible', 'quote-inline'], true)) {
                $keep[] = $token;
            }
        }
        return implode(' ', array_unique($keep));
    };

    $clean = null;
    $clean = static function (\DOMNode $parent) use (&$clean, $doc, $allowedTags, $dropWithContent, $safeClass): void {
        // Iterate over a static copy: the loop below changes the child list.
        foreach (iterator_to_array($parent->childNodes) as $node) {
            if ($node instanceof \DOMText) continue;
            if (!$node instanceof \DOMElement) {
                // Comments, processing instructions, CDATA: remove.
                $parent->removeChild($node);
                continue;
            }
            $tag = strtolower($node->tagName);
            if (in_array($tag, $dropWithContent, true)) {
                $parent->removeChild($node);
                continue;
            }
            $clean($node);
            if (!in_array($tag, $allowedTags, true)) {
                // Unknown element: keep its (already cleaned) children, drop the tag.
                while ($node->firstChild) $parent->insertBefore($node->firstChild, $node);
                $parent->removeChild($node);
                continue;
            }

            $href = $tag === 'a' ? trim(html_entity_decode((string)$node->getAttribute('href'), ENT_QUOTES | ENT_HTML5, 'UTF-8')) : '';
            $relTokens = $tag === 'a' ? (preg_split('/\s+/', strtolower(trim((string)$node->getAttribute('rel')))) ?: []) : [];
            $class = ($tag === 'a' || $tag === 'span') ? $safeClass((string)$node->getAttribute('class')) : '';

            foreach (iterator_to_array($node->attributes) as $attr) {
                $node->removeAttribute($attr->nodeName);
            }
            if ($class !== '') $node->setAttribute('class', $class);
            if ($tag === 'a') {
                if (preg_match('~^https?://~i', $href) && !preg_match('/[\x00-\x20]/', $href)) {
                    $node->setAttribute('href', $href);
                }
                $node->setAttribute('rel', in_array('me', $relTokens, true)
                    ? 'me nofollow noopener noreferrer'
                    : 'nofollow noopener noreferrer');
                $node->setAttribute('target', '_blank');
            }
        }
    };
    $clean($root);

    $html = '';
    foreach ($root->childNodes as $child) {
        $html .= $doc->saveHTML($child);
    }
    // Normalise apostrophe entities: some servers encode them unnecessarily,
    // and Ivory may not decode them when showing bio as plain text fallback.
    return str_replace(['&apos;', '&#039;', '&#39;'], "'", $html);
}

/**
 * The domain itself and every parent domain, lowercased:
 * "a.b.example.com" gives a.b.example.com, b.example.com, example.com.
 * The bare top-level label is left out.
 *
 * @return list<string>
 */
function domain_and_parents(string $domain): array
{
    $domain = strtolower(trim($domain, " \t\n\r\0\x0B."));
    if ($domain === '') return [];
    $labels = explode('.', $domain);
    $out = [];
    for ($i = 0; $i < count($labels) - 1; $i++) {
        $out[] = implode('.', array_slice($labels, $i));
    }
    return $out ?: [$domain];
}

/**
 * Check if a domain is in the domain_blocks table.
 */
function is_domain_blocked(string $domain): bool
{
    // A block on a domain also covers its subdomains, otherwise a blocked
    // server could keep federating from any other subdomain of the same name.
    $candidates = domain_and_parents($domain);
    if (!$candidates) return false;
    try {
        $in = implode(',', array_fill(0, count($candidates), '?'));
        return (bool)\App\Models\DB::one("SELECT 1 FROM domain_blocks WHERE lower(domain) IN ($in)", $candidates);
    } catch (\Throwable) {
        return false;
    }
}
