<?php
declare(strict_types=1);

namespace App\Controllers\Api;

use App\Models\{OAuthModel, DB};

class AppsCtrl
{
    public function create(array $p): void
    {
        // Registration needs no account, so limit it per address to keep the
        // apps table from being filled by a script.
        rate_limit_enforce('apps_create:' . client_ip(), 30, 3600, 'Too many app registrations, try again later');
        $d = req_body();
        if (empty($d['client_name'])) err_out('client_name required', 422);
        if (array_key_exists('scope', $d) || array_key_exists('scopes', $d)) {
            $requested = (string)($d['scopes'] ?? $d['scope'] ?? '');
            if (trim($requested) !== '' && OAuthModel::normalizeScopes($requested) === '') {
                err_out('invalid_scope', 422);
            }
        }
        $app = OAuthModel::createApp($d);
        json_out(OAuthModel::appToMasto($app));
    }

    /**
     * GET /api/v1/apps/verify_credentials
     * Returns the Application entity for the current bearer token.
     * Used by Mastodon iOS and Ivory to verify the app registration is still valid.
     */
    public function verifyCredentials(array $p): void
    {
        $tok = bearer();
        if (!$tok) err_out('Unauthorized', 401);

        $row = OAuthModel::tokenByValue($tok);
        if (!$row) err_out('Unauthorized', 401);

        OAuthModel::touchTokenUsage($row);

        $app = DB::one('SELECT * FROM oauth_apps WHERE id=?', [$row['app_id']]);
        if (!$app) err_out('Not found', 404);

        json_out(OAuthModel::appToMasto($app));
    }
}
