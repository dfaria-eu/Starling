<?php
declare(strict_types=1);

namespace App\Controllers\Api;

use App\Models\{DB, UserModel, StatusModel, OAuthModel, MediaModel, RemoteActorModel};
use App\ActivityPub\{Builder, Delivery};

    class AccountsCtrl
    {
    private function primeRemoteStatusesFromOutbox(array $remote, int $limit): void
    {
        $outboxUrl = $remote['outbox_url'] ?? '';
        if ($outboxUrl === '') return;
        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];

        $accept = 'application/activity+json';
        $outbox = RemoteActorModel::httpGet($outboxUrl, $accept);
        if (!$outbox) {
            $outbox = RemoteActorModel::httpGet($outboxUrl . (str_contains($outboxUrl, '?') ? '&' : '?') . 'page=true', $accept);
        }
        if (!$outbox) return;

        $items = $outbox['orderedItems'] ?? $outbox['items'] ?? null;
        if (!is_array($items) && isset($outbox['first'])) {
            $firstUrl = is_string($outbox['first']) ? $outbox['first'] : ($outbox['first']['id'] ?? '');
            if ($firstUrl !== '') {
                $page  = RemoteActorModel::httpGet($firstUrl, $accept);
                $items = $page['orderedItems'] ?? $page['items'] ?? [];
            }
        }
        if (!is_array($items)) return;

        $now = now_iso();
        foreach (array_slice($items, 0, $limit) as $item) {
            $obj = null;
            if (is_array($item)) {
                $type = $item['type'] ?? '';
                if (in_array($type, $noteTypes, true)) {
                    $obj = $item;
                } elseif (in_array($type, ['Create', 'Update'], true) && is_array($item['object'] ?? null)) {
                    $obj = $item['object'];
                }
            }
            if (!is_array($obj) || !in_array((string)($obj['type'] ?? ''), $noteTypes, true)) continue;

            $uri = (string)($obj['id'] ?? '');
            if ($uri === '' || StatusModel::byUri($uri)) continue;
            $statusId = flake_id();
            $replyToId = null;
            $replyToUid = null;
            $inReplyTo = $obj['inReplyTo'] ?? null;
            if (is_string($inReplyTo) && $inReplyTo !== '') {
                $parent = StatusModel::byUri($inReplyTo);
                if ($parent) {
                    $replyToId = $parent['id'];
                    $replyToUid = $parent['user_id'];
                } else {
                    $replyToId = $inReplyTo;
                }
            }
            $quoteOfId = null;
            $quoteUri = $obj['quoteUri'] ?? $obj['quoteUrl'] ?? $obj['_misskey_quote'] ?? null;
            if (is_string($quoteUri) && $quoteUri !== '') {
                $quoted = StatusModel::byUri($quoteUri);
                if ($quoted) {
                    $quoteOfId = $quoted['id'];
                }
            }

            DB::insertIgnore('statuses', [
                'id'              => $statusId,
                'uri'             => $uri,
                'user_id'         => $remote['id'],
                'reply_to_id'     => $replyToId,
                'reply_to_uid'    => $replyToUid,
                'reblog_of_id'    => null,
                'quote_of_id'     => $quoteOfId,
                'title'           => self::apExtractTitle($obj),
                'content'         => self::apExtractContent($obj),
                'cw'              => self::apExtractContentWarning($obj),
                'visibility'      => self::apVisibility($obj['to'] ?? [], $obj['cc'] ?? []),
                'language'        => is_array($obj['contentMap'] ?? null)
                    ? (array_key_first((array)$obj['contentMap']) ?? 'en')
                    : self::apStr($obj['language'] ?? 'en', 'en'),
                'sensitive'       => (int)bool_val($obj['sensitive'] ?? false),
                'local'           => 0,
                'reply_count'     => 0,
                'reblog_count'    => 0,
                'favourite_count' => 0,
                'created_at'      => is_string($obj['published'] ?? null) ? $obj['published'] : $now,
                'updated_at'      => is_string($obj['updated'] ?? null) ? $obj['updated'] : (is_string($obj['published'] ?? null) ? $obj['published'] : $now),
            ]);

            if ($replyToId && !str_starts_with((string)$replyToId, 'http')) {
                DB::run('UPDATE statuses SET reply_count=reply_count+1 WHERE id=?', [$replyToId]);
            }

            foreach (self::apList($obj['attachment'] ?? []) as $pos => $att) {
                if (!is_array($att)) continue;
                $url = self::attachmentUrl($att);
                if (!$url) continue;
                $mime = self::apStr($att['mediaType'] ?? '');
                $type = match (true) {
                    str_starts_with($mime, 'video/') => 'video',
                    str_starts_with($mime, 'audio/') => 'audio',
                    str_starts_with($mime, 'image/') => 'image',
                    default => 'unknown',
                };
                $mid = uuid();
                DB::insertIgnore('media_attachments', [
                    'id'          => $mid,
                    'user_id'     => $remote['id'],
                    'status_id'   => null,
                    'type'        => $type,
                    'url'         => $url,
                    'preview_url' => self::attachmentPreviewUrl($att, $obj['preview'] ?? null) ?: $url,
                    'description' => self::attachmentDescription($att, $obj['preview'] ?? null),
                    'blurhash'    => self::apStr($att['blurhash'] ?? ''),
                    'width'       => self::attachmentDimension($att, $obj['preview'] ?? null, 'width'),
                    'height'      => self::attachmentDimension($att, $obj['preview'] ?? null, 'height'),
                    'created_at'  => $now,
                ]);
                DB::insertIgnore('status_media', [
                    'status_id' => $statusId,
                    'media_id'  => $mid,
                    'position'  => $pos,
                ]);
            }

            foreach (self::apList($obj['tag'] ?? []) as $tag) {
                if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
                $tagName = strtolower(ltrim((string)($tag['name'] ?? ''), '#'));
                if ($tagName === '') continue;
                DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
                $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                if ($ht) {
                    DB::insertIgnore('status_hashtags', ['status_id' => $statusId, 'hashtag_id' => $ht['id']]);
                }
            }

            if (($obj['type'] ?? '') === 'Question') {
                \App\Models\PollModel::syncRemoteQuestion($statusId, $obj);
            }
        }

        $cachedCount = (int)(DB::one(
            'SELECT COUNT(*) n FROM statuses WHERE user_id=?',
            [$remote['id']]
        )['n'] ?? 0);
        if ($cachedCount > (int)($remote['status_count'] ?? 0)) {
            DB::run(
                'UPDATE remote_actors SET status_count=?, fetched_at=? WHERE id=?',
                [$cachedCount, $now, $remote['id']]
            );
        }
    }

    private static function apVisibility(mixed $to, mixed $cc): string
    {
        if (is_string($to)) $to = [$to];
        if (is_string($cc)) $cc = [$cc];
        if (!is_array($to)) $to = [];
        if (!is_array($cc)) $cc = [];

        $pubAliases = [
            'https://www.w3.org/ns/activitystreams#Public',
            'as:Public',
            'Public',
        ];
        $isPublic = static fn(array $arr): bool => (bool)array_intersect($pubAliases, $arr);

        if ($isPublic($to)) return 'public';
        if ($isPublic($cc)) return 'unlisted';
        foreach (array_merge($to, $cc) as $t) {
            if (is_string($t) && str_ends_with($t, '/followers')) return 'private';
        }
        return 'direct';
    }

    private static function apStr(mixed $v, string $default = ''): string
    {
        if (is_string($v)) return $v;
        if (is_array($v)) {
            if (isset($v['@value'])) return (string)$v['@value'];
            $first = reset($v);
            return is_string($first) ? $first : $default;
        }
        return $default;
    }

    private static function apExtractContent(array $obj): string
    {
        $content = self::apStr($obj['content'] ?? '');
        if ($content !== '') return $content;
        if (is_array($obj['contentMap'] ?? null)) {
            foreach ($obj['contentMap'] as $text) {
                if (is_string($text) && $text !== '') return $text;
            }
        }
        return self::apStr($obj['name'] ?? '');
    }

    private static function apExtractTitle(array $obj): string
    {
        $type = (string)($obj['type'] ?? '');
        if (!in_array($type, ['Article', 'Page', 'Video', 'Audio', 'Event'], true)) {
            return '';
        }

        $title = trim(strip_tags(html_entity_decode(self::apStr($obj['name'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8')));
        if ($title === '') return '';

        $content = trim(strip_tags(html_entity_decode(self::apStr($obj['content'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8')));
        if ($content === '' && is_array($obj['contentMap'] ?? null)) {
            foreach ($obj['contentMap'] as $text) {
                if (!is_string($text) || trim($text) === '') continue;
                $content = trim(strip_tags(html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8')));
                break;
            }
        }
        if ($content === '') return '';
        if (mb_strtolower($content, 'UTF-8') === mb_strtolower($title, 'UTF-8')) return '';

        return mb_substr($title, 0, 500, 'UTF-8');
    }

    private static function apExtractContentWarning(array $obj, string $default = ''): string
    {
        $summary = self::apStr($obj['summary'] ?? '', $default);
        if ($summary === '') return '';

        $type = (string)($obj['type'] ?? '');
        if (in_array($type, ['Article', 'Page', 'Video', 'Audio', 'Event'], true) && empty($obj['sensitive'])) {
            return '';
        }

        return $summary;
    }

    private static function apList(mixed $value): array
    {
        if ($value === null || $value === '') return [];
        if (is_array($value)) {
            if (array_is_list($value)) return $value;
            return [$value];
        }
        return [$value];
    }

    private static function attachmentUrl(array $att): string
    {
        $url = $att['url'] ?? '';
        if (is_string($url)) return $url;
        if (is_array($url)) {
            foreach (self::apList($url) as $candidate) {
                if (is_string($candidate) && $candidate !== '') return $candidate;
                if (is_array($candidate)) {
                    $href = self::apStr($candidate['href'] ?? $candidate['url'] ?? '');
                    if ($href !== '') return $href;
                }
            }
        }
        return '';
    }

    private static function attachmentPreviewUrl(array $att, mixed $preview = null): string
    {
        $candidate = self::attachmentUrl(is_array($preview) ? $preview : []);
        if ($candidate !== '') return $candidate;

        $previewObj = $att['preview'] ?? $att['icon'] ?? null;
        if (is_array($previewObj)) {
            $candidate = self::attachmentUrl($previewObj);
            if ($candidate !== '') return $candidate;
        }

        return '';
    }

    private static function attachmentDimension(array $att, mixed $preview, string $key): ?int
    {
        $value = $att[$key] ?? null;
        if (is_int($value)) return $value;
        if (is_numeric($value)) return (int)$value;
        if (is_array($preview)) {
            $value = $preview[$key] ?? null;
            if (is_int($value)) return $value;
            if (is_numeric($value)) return (int)$value;
        }
        return null;
    }

    private static function attachmentDescription(array $att, mixed $preview = null): string
    {
        $description = self::apStr($att['name'] ?? '');
        if ($description !== '') return $description;
        if (is_array($preview)) {
            return self::apStr($preview['name'] ?? '');
        }
        return '';
    }

    // ── Registration ─────────────────────────────────────────

    public function register(array $p): void
    {
        if (!AP_OPEN_REG) err_out('Registration closed', 403);

        $d  = req_body();
        $un = trim(strtolower($d['username'] ?? ''));
        $em = trim(strtolower($d['email'] ?? ''));
        $pw = $d['password'] ?? '';

        if (!$un || !$em || !$pw)                   err_out('username, email and password required', 422);
        if (!preg_match('/^\w{1,30}$/', $un))        err_out('Invalid username', 422);
        if (!filter_var($em, FILTER_VALIDATE_EMAIL)) err_out('Invalid email', 422);
        if (strlen($pw) < 8)                         err_out('Password too short (min 8)', 422);
        // Check if username exists (including suspended accounts)
        $existingUser = UserModel::byUsernameAny($un);
        if ($existingUser) {
            if ($existingUser['is_suspended']) err_out('Account suspended', 403);
            err_out('Username taken', 422);
        }
        $existingEmail = UserModel::byEmailAny($em);
        if ($existingEmail) {
            if ($existingEmail['is_suspended']) err_out('Account suspended', 403);
            err_out('Email registered', 422);
        }

        $clientId = (string)($d['client_id'] ?? '');
        $app   = $clientId !== ''
            ? OAuthModel::appByClientId($clientId)
            : ['id' => '', 'scopes' => 'read write follow push'];
        if ($clientId !== '' && !$app) err_out('Invalid client', 422);
        $user  = UserModel::create(['username' => $un, 'email' => $em, 'password' => $pw]);
        $token = OAuthModel::createToken($app['id'], $user['id'], $app['scopes']);

        json_out(['access_token' => $token, 'token_type' => 'Bearer', 'scope' => $app['scopes'], 'created_at' => time(), 'expires_in' => OAuthModel::tokenExpiresIn()]);
    }

    // ── Credentials ──────────────────────────────────────────

    public function verifyCredentials(array $p): void
    {
        $user = require_auth('read');
        json_out(UserModel::toMasto($user, $user['id'], true));
    }

    public function updateCredentials(array $p): void
    {
        $user = require_auth(['write', 'write:accounts']);
        $d    = req_body();
        $upd  = [];
        $src  = is_array($d['source'] ?? null) ? $d['source'] : [];

        if (isset($d['display_name'])) $upd['display_name'] = safe_str($d['display_name'], 100);
        if (isset($d['note']))         $upd['bio']          = safe_str($d['note'], 500);
        elseif (isset($src['note']))   $upd['bio']          = safe_str((string)$src['note'], 500);
        if (isset($d['locked']))       $upd['is_locked']    = (int)bool_val($d['locked']);
        if (isset($d['bot']))          $upd['is_bot']       = (int)bool_val($d['bot']);
        if (isset($d['discoverable'])) $upd['discoverable'] = (int)bool_val($d['discoverable']);
        if (isset($d['indexable']))    $upd['indexable']    = (int)bool_val($d['indexable']);

        $fieldAttrs = $d['fields_attributes'] ?? ($src['fields_attributes'] ?? null);
        if ($fieldAttrs === null && isset($src['fields']) && is_array($src['fields'])) {
            $fieldAttrs = $src['fields'];
        }
        if ($fieldAttrs !== null) {
            $actorUrl = actor_url($user['username']);
            $fields = [];
            foreach (array_slice((array)$fieldAttrs, 0, 4) as $f) {
                $name  = trim((string)($f['name']  ?? ''));
                $value = trim((string)($f['value'] ?? ''));
                if ($name === '') continue;
                // Always re-check profile verification so stale rel=me claims do not persist forever.
                $verifiedAt = \App\Models\UserModel::verifyRelMe($value, $actorUrl);
                $fields[] = ['name' => $name, 'value' => $value, 'verified_at' => $verifiedAt];
            }
            $upd['fields'] = json_encode($fields);
        }

        // Preferences (posting defaults) and settings that may arrive inside source[...]
        if ($src) {
            $existingPrefs = json_decode($user['preferences'] ?? '{}', true) ?: [];
            if (isset($src['privacy']))       $existingPrefs['posting:default:visibility'] = $src['privacy'];
            if (isset($src['sensitive']))     $existingPrefs['posting:default:sensitive']  = bool_val($src['sensitive']);
            if (isset($src['language']))      $existingPrefs['posting:default:language']   = $src['language'];
            if (isset($src['quote_policy']))  $existingPrefs['posting:default:quote_policy'] = \App\Models\StatusModel::normalizeQuotePolicy((string)$src['quote_policy']);
            if (array_key_exists('expire_after', $src)) {
                $expireAfter = (int)($src['expire_after'] ?? 0);
                $existingPrefs['posting:default:expire_after'] = $expireAfter > 0 ? $expireAfter : null;
            }
            if (isset($src['reading:expand:media']))    $existingPrefs['reading:expand:media']    = (string)$src['reading:expand:media'];
            if (isset($src['reading:expand:spoilers'])) $existingPrefs['reading:expand:spoilers'] = bool_val($src['reading:expand:spoilers']);
            if (isset($src['reading:autoplay:gifs']))   $existingPrefs['reading:autoplay:gifs']   = bool_val($src['reading:autoplay:gifs']);
            $upd['preferences'] = json_encode($existingPrefs);
            // Some clients send discoverable/indexable inside source instead of top-level
            if (isset($src['indexable']))    $upd['indexable']    = (int)bool_val($src['indexable']);
            if (isset($src['discoverable'])) $upd['discoverable'] = (int)bool_val($src['discoverable']);
        }

        if (isset($_FILES['avatar'])) {
            $m = MediaModel::uploadImage($_FILES['avatar'], $user['id']);
            if (!$m) err_out('Avatar upload failed (image type or size not allowed)', 422);
            $upd['avatar'] = $m['url'];
        }
        if (isset($_FILES['header'])) {
            $m = MediaModel::uploadImage($_FILES['header'], $user['id']);
            if (!$m) err_out('Header upload failed (image type or size not allowed)', 422);
            $upd['header'] = $m['url'];
        }

        // Password change: requires current_password + new password
        if (isset($d['current_password']) && isset($d['password'])) {
            if (!password_verify($d['current_password'], $user['password'] ?? ''))
                err_out('Current password is incorrect.', 422);
            if (strlen($d['password']) < 8)
                err_out('New password must be at least 8 characters long.', 422);
            $upd['password'] = password_hash($d['password'], PASSWORD_BCRYPT);
        }

        if ($upd) {
            UserModel::update($user['id'], $upd);
            if (isset($upd['password'])) {
                // A new password must end the other sessions: whoever knew the old
                // one may already hold a token. Keep only the token making this request.
                $ctx = auth_context();
                \App\Models\OAuthModel::revokeUserTokens($user['id'], (string)($ctx['token']['token'] ?? ''));
            }
            // Federate actor update to followers (skip if only password changed)
            if (array_diff_key($upd, ['password' => 1])) {
                $updated = UserModel::byId($user['id']);
                \App\ActivityPub\Delivery::queueToFollowers($updated, \App\ActivityPub\Builder::updateActor($updated));
            }
        }
        json_out(UserModel::toMasto(UserModel::byId($user['id']), $user['id'], true));
    }

    // ── Account lookup ───────────────────────────────────────

    /**
     * GET /api/v1/accounts/lookup?acct=user@domain
     * Used by Ivory and other clients to resolve a handle to an account object.
     */
    public function lookup(array $p): void
    {
        $viewer = authed_user();
        $viewerId = $viewer['id'] ?? null;
        $acct = trim($_GET['acct'] ?? '');
        if (!$acct) err_out('Missing acct parameter', 422);

        if (str_contains($acct, '@')) {
            [$username, $domain] = $this->splitLookupAcct($acct);
            $domain = strtolower($domain);
            if (is_local($domain)) {
                $u = UserModel::byUsername($username);
                if ($u && !$this->isHiddenFromViewer($viewerId, $u['id'])) json_out(UserModel::toMasto($u));
                err_out('Not found', 404);
            }
            if ($viewerId && in_array($domain, StatusModel::blockedDomains($viewerId), true)) {
                err_out('Not found', 404);
            }
            // Remote: try cached first, then fetch via WebFinger
            $ra = DB::one('SELECT * FROM remote_actors WHERE LOWER(username)=? AND domain=?', [strtolower($username), $domain]);
            if (!$ra) {
                $ra = \App\Models\RemoteActorModel::fetchByAcct($username, $domain);
            } else {
                $actorId = $ra['id'];
                $needsVerificationRefresh = \App\Models\RemoteActorModel::hasUnverifiedVerifiableFields($ra);
                if ($needsVerificationRefresh && bool_val($_GET['refresh'] ?? false)) {
                    if (throttle_allow('remote_actor_verify_refresh:' . $actorId, 60)) {
                        $fresh = \App\Models\RemoteActorModel::fetch($actorId, true);
                        if ($fresh) $ra = $fresh;
                    }
                } elseif (((int)$ra['follower_count'] === 0 && (int)$ra['following_count'] === 0
                       && time() - (int)strtotime($ra['fetched_at']) > 300)
                       || $needsVerificationRefresh) {
                    defer_after_response(static function () use ($actorId, $needsVerificationRefresh): void {
                        $key = $needsVerificationRefresh
                            ? 'remote_actor_verify_refresh:' . $actorId
                            : 'remote_actor_refresh:' . $actorId;
                        if (throttle_allow($key, 1800)) {
                            \App\Models\RemoteActorModel::fetch($actorId, true);
                        }
                    });
                }
            }
            if ($ra && !$this->isHiddenFromViewer($viewerId, $ra['id'], $ra['domain'] ?? null)) json_out(UserModel::remoteToMasto($ra));
            err_out('Not found', 404);
        }

        // No domain → look up local user
        $u = UserModel::byUsername(ltrim($acct, '@'));
        if ($u && !$this->isHiddenFromViewer($viewerId, $u['id'])) json_out(UserModel::toMasto($u));
        err_out('Not found', 404);
    }

    private function splitLookupAcct(string $acct): array
    {
        $acct = ltrim(trim($acct), '@');
        $parts = explode('@', $acct);
        $domain = strtolower((string)array_pop($parts));
        $username = implode('@', $parts);

        // Mastodon iOS 2026.02 can ask lookup for "user@domain@domain" when
        // refreshing a remote profile. Accept that form so the profile leaves
        // its updating state and the follow button stops spinning.
        $duplicateSuffix = '@' . $domain;
        if ($domain !== '' && str_ends_with(strtolower($username), $duplicateSuffix)) {
            $username = substr($username, 0, -strlen($duplicateSuffix));
        }

        return [$username, $domain];
    }

    public function show(array $p): void
    {
        $viewer = authed_user();
        $viewerId = $viewer['id'] ?? null;
        [$local, $remote] = $this->resolve($p['id']);
        if ($local)  {
            if ($this->isHiddenFromViewer($viewerId, $local['id'])) err_out('Not found', 404);
            json_out(UserModel::toMasto($local));
            return;
        }
        if ($remote) {
            if ($this->isHiddenFromViewer($viewerId, $remote['id'], $remote['domain'] ?? null)) err_out('Not found', 404);
            // Never block profile rendering on remote refreshes. Refresh after the response
            // so iOS/web profile screens don't sit forever with the follow button spinning.
            $age = time() - (int)strtotime($remote['fetched_at']);
            $needsVerificationRefresh = RemoteActorModel::hasUnverifiedVerifiableFields($remote);
            if ($age > 300 || $needsVerificationRefresh) {
                $actorId = $remote['id'];
                defer_after_response(static function () use ($actorId, $needsVerificationRefresh): void {
                    $key = $needsVerificationRefresh
                        ? 'remote_actor_verify_refresh:' . $actorId
                        : 'remote_actor_refresh:' . $actorId;
                    if (throttle_allow($key, 1800)) {
                        RemoteActorModel::fetch($actorId, true);
                    }
                });
            }
            json_out(UserModel::remoteToMasto($remote));
            return;
        }
        err_out('Not found', 404);
    }

    public function statuses(array $p): void
    {
        $viewer = authed_user();
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);

        $limit   = max(1, min((int)($_GET['limit'] ?? 20), 40));
        $maxId   = $_GET['max_id']   ?? null;
        $sinceId = $_GET['since_id'] ?? null;
        $minId   = $_GET['min_id']   ?? null;
        $exRep   = filter_var($_GET['exclude_replies'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $exReb   = filter_var($_GET['exclude_reblogs'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $onlyM   = filter_var($_GET['only_media']     ?? false, FILTER_VALIDATE_BOOLEAN);
        $pinned  = filter_var($_GET['pinned']         ?? false, FILTER_VALIDATE_BOOLEAN);
        $tagged  = $_GET['tagged'] ?? null;

        // ID interno (UUID para locais, URL AP para remotos)
        $userId = $local ? $local['id'] : $remote['id'];

        if ($pinned) {
            // Remote accounts: we don't cache their pin list — return empty rather than
            // confusing clients with random recent posts having pinned:false.
            if (!$local) { json_out([]); return; }

            $pins = DB::all(
                'SELECT s.* FROM statuses s JOIN status_pins sp ON sp.status_id=s.id
                 WHERE sp.user_id=?
                   AND (s.expires_at IS NULL OR s.expires_at=\'\' OR s.expires_at>?)
                 ORDER BY sp.created_at DESC LIMIT ?',
                [$userId, now_iso(), $limit]
            );
            $viewerId = $viewer['id'] ?? null;
            json_out(array_values(array_filter(array_map(
                static function (array $s) use ($viewerId): ?array {
                    if (!StatusModel::canView($s, $viewerId)) return null;
                    return StatusModel::toMasto($s, $viewerId);
                },
                $pins
            ))));
            return;
        }

        // Verificar quantos posts temos localmente para esta conta
        $localCount = (int)(DB::one(
            "SELECT COUNT(*) AS n FROM statuses
             WHERE user_id=?
               AND (expires_at IS NULL OR expires_at='' OR expires_at>?)",
            [$userId, now_iso()]
        )['n'] ?? 0);

        // Para contas remotas sem posts locais, prime o cache depois da resposta.
        // Bloquear aqui faz o perfil remoto parecer "preso" no iOS/web.
        if ($remote && $localCount === 0 && !$maxId && !$sinceId) {
            $remoteCopy = $remote;
            defer_after_response(function () use ($remoteCopy, $limit): void {
                if (throttle_allow('remote_outbox_prime:' . ($remoteCopy['id'] ?? ''), 1800)) {
                    $this->primeRemoteStatusesFromOutbox($remoteCopy, $limit);
                }
            });
        }

        // Visibility filter: direct messages are never public; private/followers-only
        // posts are only visible to the author or their followers.
        $viewerId = $viewer['id'] ?? null;
        $isOwner  = $viewerId && ($viewerId === $userId);
        if ($isOwner) {
            // Owner sees all their own posts
            $visFilter = '';
        } elseif ($viewerId && $local) {
            // Authenticated viewer: can see public, unlisted, and private if following
            $isFollowing = (bool)DB::one(
                'SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=0',
                [$viewerId, $userId]
            );
            $visFilter = $isFollowing
                ? " AND s.visibility IN ('public','unlisted','private')"
                : " AND s.visibility IN ('public','unlisted')";
        } else {
            // Unauthenticated or remote account: only public + unlisted
            $visFilter = " AND s.visibility IN ('public','unlisted')";
        }

        $sql = 'SELECT s.* FROM statuses s WHERE s.user_id=? AND (s.expires_at IS NULL OR s.expires_at=\'\' OR s.expires_at>?)' . $visFilter;
        $par = [$userId, now_iso()];

        // Paginação por (created_at, id) — cursor composto evita duplicados
        if ($maxId) {
            $ref = DB::one('SELECT created_at, id FROM statuses WHERE id=?', [$maxId]);
            if (!$ref && ctype_digit($maxId)) {
                $ms  = ((int)$maxId >> 16) + 1262304000000;
                $ref = ['created_at' => gmdate('Y-m-d\TH:i:s.000\Z', (int)($ms / 1000)), 'id' => $maxId];
            }
            if ($ref) { $sql .= ' AND (s.created_at < ? OR (s.created_at = ? AND s.id < ?))'; $par[] = $ref['created_at']; $par[] = $ref['created_at']; $par[] = $ref['id']; }
        }
        if ($sinceId) {
            $ref = DB::one('SELECT created_at, id FROM statuses WHERE id=?', [$sinceId]);
            if (!$ref && ctype_digit($sinceId)) {
                $ms  = ((int)$sinceId >> 16) + 1262304000000;
                $ref = ['created_at' => gmdate('Y-m-d\TH:i:s.000\Z', (int)($ms / 1000)), 'id' => $sinceId];
            }
            if ($ref) { $sql .= ' AND (s.created_at > ? OR (s.created_at = ? AND s.id > ?))'; $par[] = $ref['created_at']; $par[] = $ref['created_at']; $par[] = $ref['id']; }
        }
        if ($minId) {
            $ref = DB::one('SELECT created_at, id FROM statuses WHERE id=?', [$minId]);
            if (!$ref && ctype_digit($minId)) {
                $ms  = ((int)$minId >> 16) + 1262304000000;
                $ref = ['created_at' => gmdate('Y-m-d\TH:i:s.000\Z', (int)($ms / 1000)), 'id' => $minId];
            }
            if ($ref) { $sql .= ' AND (s.created_at > ? OR (s.created_at = ? AND s.id > ?))'; $par[] = $ref['created_at']; $par[] = $ref['created_at']; $par[] = $ref['id']; }
        }
        if ($exRep) $sql .= ' AND s.reply_to_id IS NULL';
        if ($exReb) $sql .= ' AND s.reblog_of_id IS NULL';
        if ($onlyM) $sql .= ' AND s.id IN (SELECT status_id FROM status_media)';
        if ($tagged) {
            $htag  = mb_strtolower(ltrim((string)$tagged, '#'), 'UTF-8');
            $sql  .= ' AND s.id IN (SELECT sh.status_id FROM status_hashtags sh JOIN hashtags h ON h.id=sh.hashtag_id WHERE h.name=?)';
            $par[] = $htag;
        }
        if ($minId) {
            $sql .= ' ORDER BY s.created_at ASC, s.id ASC LIMIT ?';
        } else {
            $sql .= ' ORDER BY s.created_at DESC, s.id DESC LIMIT ?';
        }
        $par[] = $limit;

        $rows = DB::all($sql, $par);
        $out  = array_values(array_filter(
            array_map(fn($s) => StatusModel::toMasto($s, $viewer['id'] ?? null), $rows)
        ));
        if ($minId && $out) $out = array_reverse($out);
        if ($rows) {
            $base       = ap_url('api/v1/accounts/' . $p['id'] . '/statuses');
            $common     = array_filter([
                'limit'            => $limit,
                'exclude_replies'  => $exRep ? 'true' : null,
                'exclude_reblogs'  => $exReb ? 'true' : null,
                'only_media'       => $onlyM ? 'true' : null,
                'pinned'           => $pinned ? 'true' : null,
                'tagged'           => $tagged ?: null,
            ]);
            $nextId = $minId ? reset($rows)['id'] : end($rows)['id'];
            $prevId = $minId ? end($rows)['id'] : reset($rows)['id'];
            $nextParams = http_build_query(array_merge($common, ['max_id' => $nextId]));
            $prevParams = http_build_query(array_merge($common, ['min_id' => $prevId]));
            header(sprintf('Link: <%s?%s>; rel="next", <%s?%s>; rel="prev"', $base, $nextParams, $base, $prevParams));
        }
        json_out($out);
    }

    public function followers(array $p): void
    {
        $viewer = authed_user();
        $viewerId = $viewer['id'] ?? null;
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);

        // Remote account: fetch followers collection from their server
        if (!$local && $remote) {
            $limit = max(1, min((int)($_GET['limit'] ?? 40), 80));
            json_out($this->remoteCollection($remote['followers_url'] ?? '', $limit, $viewerId));
            return;
        }

        $limit = max(1, min((int)($_GET['limit'] ?? 40), 80));
        $maxId = $_GET['max_id'] ?? null;

        $sql = 'SELECT follower_id, id FROM follows WHERE following_id=? AND pending=0';
        $par = [$local['id']];
        if ($maxId) {
            $ref = DB::one('SELECT created_at, id FROM follows WHERE id=?', [$maxId]);
            if ($ref) {
                $sql .= ' AND (created_at < ? OR (created_at = ? AND id < ?))';
                $par[] = $ref['created_at']; $par[] = $ref['created_at']; $par[] = $ref['id'];
            }
        }
        $sql .= ' ORDER BY created_at DESC, id DESC LIMIT ?'; $par[] = $limit;

        $rows = DB::all($sql, $par);
        $out  = [];
        foreach ($rows as $r) {
            $u = UserModel::byId($r['follower_id']);
            if ($u) {
                if (!empty($u['is_suspended'])) continue;
                if (!$this->isHiddenFromViewer($viewerId, $u['id'])) $out[] = UserModel::toMasto($u);
                continue;
            }
            $ra = DB::one('SELECT * FROM remote_actors WHERE id=?', [$r['follower_id']]);
            if ($ra && !$this->isHiddenFromViewer($viewerId, $ra['id'], $ra['domain'] ?? null)) $out[] = UserModel::remoteToMasto($ra);
        }
        if ($rows && count($rows) === $limit) {
            $base = ap_url("api/v1/accounts/{$p['id']}/followers");
            header(sprintf('Link: <%s?%s>; rel="next"', $base, http_build_query(['limit' => $limit, 'max_id' => end($rows)['id']])));
        }
        json_out($out);
    }

    public function following(array $p): void
    {
        $viewer = authed_user();
        $viewerId = $viewer['id'] ?? null;
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);

        // Remote account: fetch following collection from their server
        if (!$local && $remote) {
            $limit = max(1, min((int)($_GET['limit'] ?? 40), 80));
            json_out($this->remoteCollection($remote['following_url'] ?? '', $limit, $viewerId));
            return;
        }

        $limit = max(1, min((int)($_GET['limit'] ?? 40), 80));
        $maxId = $_GET['max_id'] ?? null;

        $sql = 'SELECT following_id, id FROM follows WHERE follower_id=? AND pending=0';
        $par = [$local['id']];
        if ($maxId) {
            $ref = DB::one('SELECT created_at, id FROM follows WHERE id=?', [$maxId]);
            if ($ref) {
                $sql .= ' AND (created_at < ? OR (created_at = ? AND id < ?))';
                $par[] = $ref['created_at']; $par[] = $ref['created_at']; $par[] = $ref['id'];
            }
        }
        $sql .= ' ORDER BY created_at DESC, id DESC LIMIT ?'; $par[] = $limit;

        $rows = DB::all($sql, $par);
        $out  = [];
        foreach ($rows as $r) {
            $u = UserModel::byId($r['following_id']);
            if ($u) {
                if (!empty($u['is_suspended'])) continue;
                if (!$this->isHiddenFromViewer($viewerId, $u['id'])) $out[] = UserModel::toMasto($u);
                continue;
            }
            $ra = DB::one('SELECT * FROM remote_actors WHERE id=?', [$r['following_id']]);
            if ($ra && !$this->isHiddenFromViewer($viewerId, $ra['id'], $ra['domain'] ?? null)) $out[] = UserModel::remoteToMasto($ra);
        }
        if ($rows && count($rows) === $limit) {
            $base = ap_url("api/v1/accounts/{$p['id']}/following");
            header(sprintf('Link: <%s?%s>; rel="next"', $base, http_build_query(['limit' => $limit, 'max_id' => end($rows)['id']])));
        }
        json_out($out);
    }

    /**
     * Fetch an ActivityPub OrderedCollection (followers or following) from a remote server,
     * resolve each actor URI to a Mastodon account object, and return the list.
     * Returns empty array if the collection is hidden or unreachable.
     */
    private function remoteCollection(string $collectionUrl, int $limit = 80, ?string $viewerId = null): array
    {
        if (!$collectionUrl) return [];
        $limit = max(1, min($limit, 80));

        $accept = 'application/activity+json';

        // Fetch collection root to get totalItems and first page URL
        $coll = \App\Models\RemoteActorModel::httpGet($collectionUrl, $accept);
        if (!$coll || !isset($coll['type'])) return [];

        // Some servers return items directly in root; others use orderedItems or first page
        $items = $coll['orderedItems'] ?? $coll['items'] ?? null;

        if (!$items && isset($coll['first'])) {
            $firstUrl = is_string($coll['first']) ? $coll['first'] : ($coll['first']['id'] ?? '');
            if ($firstUrl) {
                $page  = \App\Models\RemoteActorModel::httpGet($firstUrl, $accept);
                $items = $page['orderedItems'] ?? $page['items'] ?? [];
            }
        }

        if (!is_array($items)) return [];

        $out = [];
        foreach (array_slice($items, 0, $limit) as $item) {
            $actorUrl = is_string($item) ? $item : ($item['id'] ?? '');
            if (!$actorUrl) continue;

            // Check local cache first, fetch if missing
            $ra = DB::one('SELECT * FROM remote_actors WHERE id=?', [$actorUrl])
               ?? \App\Models\RemoteActorModel::fetch($actorUrl);
            if ($ra) {
                if ($this->isHiddenFromViewer($viewerId, $ra['id'], $ra['domain'] ?? null)) {
                    continue;
                }
                $out[] = UserModel::remoteToMasto($ra);
            }
        }
        return $out;
    }

    private function isHiddenFromViewer(?string $viewerId, string $targetId, ?string $domain = null): bool
    {
        if (!$viewerId) {
            return false;
        }
        if (DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=?', [$viewerId, $targetId])) {
            return true;
        }
        if (DB::one('SELECT 1 FROM mutes WHERE user_id=? AND target_id=?', [$viewerId, $targetId])) {
            return true;
        }
        if ($domain !== null && in_array(strtolower($domain), StatusModel::blockedDomains($viewerId), true)) {
            return true;
        }
        return false;
    }

    // ── Follow / unfollow ─────────────────────────────────────

    public function follow(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:follows']);
        [$local, $remote] = $this->resolve($p['id']);

        // Determine canonical target ID (local UUID or remote AP URL)
        if ($local) {
            $targetId = $local['id'];
            if ($viewer['id'] === $targetId) err_out('Cannot follow yourself', 422);
        } elseif ($remote) {
            $targetId = $remote['id']; // AP URL
        } else {
            err_out('Not found', 404);
        }

        $d = req_body();
        $hasNotify = array_key_exists('notify', $d) || array_key_exists('notify', $_GET);
        $notifyInput = array_key_exists('notify', $d) ? $d['notify'] : ($_GET['notify'] ?? false);
        $notify = $hasNotify ? (int)bool_val($notifyInput) : 0;
        $hasReblogs = array_key_exists('reblogs', $d) || array_key_exists('reblogs', $_GET);
        $reblogsInput = array_key_exists('reblogs', $d) ? $d['reblogs'] : ($_GET['reblogs'] ?? true);
        $showReblogs = $hasReblogs ? (int)bool_val($reblogsInput) : 1;

        $exists = DB::one('SELECT pending, notify, show_reblogs FROM follows WHERE follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
        if (!$exists) {
            $isLocked = $local ? (int)$local['is_locked'] : (int)$remote['is_locked'];
            $pending  = $isLocked ? 1 : 0;

            DB::insertIgnore('follows', [
                'id'          => uuid(),
                'follower_id' => $viewer['id'],
                'following_id'=> $targetId,
                'pending'     => $pending,
                'notify'      => $notify,
                'show_reblogs'=> $showReblogs,
                'local'       => $local ? 1 : 0,
                'created_at'  => now_iso(),
            ]);

            if (!$pending) {
                // Actualizar following_count do utilizador local sempre (local ou remoto)
                DB::run('UPDATE users SET following_count=following_count+1 WHERE id=?', [$viewer['id']]);
                if ($local) {
                    // follower_count e notificação só para contas locais
                    DB::run('UPDATE users SET follower_count=follower_count+1 WHERE id=?', [$targetId]);
                    DB::insertIgnore('notifications', [
                        'id' => flake_id(), 'user_id' => $targetId, 'from_acct_id' => $viewer['id'],
                        'type' => 'follow', 'status_id' => null, 'read_at' => null, 'created_at' => now_iso(),
                    ]);
                }
            } elseif ($local) {
                // Conta local bloqueada: notificar pedido de seguimento
                DB::insertIgnore('notifications', [
                    'id' => flake_id(), 'user_id' => $targetId, 'from_acct_id' => $viewer['id'],
                    'type' => 'follow_request', 'status_id' => null, 'read_at' => null, 'created_at' => now_iso(),
                ]);
            }

            // Federate Follow to remote actor — queued
            if ($remote) {
                $followActivity = Builder::follow($viewer, $remote['id']);
                Delivery::queueToActor($viewer, $remote, $followActivity);
            }
        } else {
            // Follow already exists: Mastodon clients may call this endpoint to adjust
            // per-follow preferences without changing the relationship itself.
            $updates = [];
            if ($hasNotify && (int)$exists['notify'] !== $notify) {
                $updates['notify'] = $notify;
            }
            if ($hasReblogs && (int)$exists['show_reblogs'] !== $showReblogs) {
                $updates['show_reblogs'] = $showReblogs;
            }
            if ($updates) {
                DB::update('follows', $updates, 'follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
            }
        }

        // Pass both the client-facing masto_id and the internal AP URL/UUID
        $clientId = $p['id'];
        json_out($this->rel($viewer['id'], $clientId, $targetId));
    }

    public function unfollow(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:follows']);
        [$local, $remote] = $this->resolve($p['id']);

        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : null);
        if (!$targetId) err_out('Not found', 404);

        $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
        if ($row) {
            DB::delete('follows', 'follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
            if (!$row['pending']) {
                // Decrementar following_count sempre (independente de local/remoto)
                DB::run('UPDATE users SET following_count=MAX(0,following_count-1) WHERE id=?', [$viewer['id']]);
                if ($local) {
                    DB::run('UPDATE users SET follower_count=MAX(0,follower_count-1) WHERE id=?', [$targetId]);
                }
            }
            // Federate Undo Follow to remote — queued
            if ($remote) {
                $activity = Builder::undoFollow($viewer, $remote['id']);
                Delivery::queueToActor($viewer, $remote, $activity);
            }
        }
        $clientId = $p['id'];
        json_out($this->rel($viewer['id'], $clientId, $targetId));
    }

    /**
     * GET /api/v1/accounts/familiar_followers
     * Returns followers of the given accounts that the viewer also follows.
     */
    public function familiarFollowers(array $p): void
    {
        $viewer = authed_user();
        $ids    = (array)($_GET['id[]'] ?? $_GET['id'] ?? []);
        $out    = [];
        foreach ($ids as $id) {
            if (!$viewer) { $out[] = ['id' => $id, 'accounts' => []]; continue; }
            // Resolve Mastodon client ID to internal ID (UUID for local, AP URL for remote)
            [$loc, $rem] = $this->resolve((string)$id);
            $internalId = $loc ? $loc['id'] : ($rem ? $rem['id'] : (string)$id);
            // Who follows $internalId AND is followed by viewer?
            $rows = DB::all(
                'SELECT f1.follower_id FROM follows f1
                 JOIN follows f2 ON f2.following_id=f1.follower_id AND f2.follower_id=?
                 WHERE f1.following_id=? AND f1.pending=0 AND f2.pending=0
                 LIMIT 5',
                [$viewer['id'], $internalId]
            );
            $accounts = [];
            foreach ($rows as $r) {
                $followerId = $r['follower_id'];
                $u = UserModel::byId($followerId);
                if ($u) {
                    if (!empty($u['is_suspended'])) {
                        continue;
                    }
                    if ($this->isHiddenFromViewer($viewer['id'], $u['id'])) {
                        continue;
                    }
                    $masto = UserModel::toMasto($u, $viewer['id']);
                    if ($masto) $accounts[] = $masto;
                    continue;
                }
                $ra = DB::one('SELECT * FROM remote_actors WHERE id=?', [$followerId]);
                if ($ra) {
                    if ($this->isHiddenFromViewer($viewer['id'], $ra['id'], $ra['domain'] ?? null)) {
                        continue;
                    }
                    $accounts[] = UserModel::remoteToMasto($ra);
                }
            }
            $out[] = ['id' => $id, 'accounts' => $accounts];
        }
        json_out($out);
    }

    public function block(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:blocks']);
        [$local, $remote] = $this->resolve($p['id']);
        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : $p['id']);
        DB::insertIgnore('blocks', ['id' => uuid(), 'user_id' => $viewer['id'], 'target_id' => $targetId, 'created_at' => now_iso()]);

        // Remove any follow in either direction (Mastodon behaviour)
        $wasFollowing = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
        if ($wasFollowing) {
            DB::delete('follows', 'follower_id=? AND following_id=?', [$viewer['id'], $targetId]);
            if (!$wasFollowing['pending']) {
                DB::run('UPDATE users SET following_count=MAX(0,following_count-1) WHERE id=?', [$viewer['id']]);
                if ($local) DB::run('UPDATE users SET follower_count=MAX(0,follower_count-1) WHERE id=?', [$targetId]);
                if ($remote) {
                    $activity = Builder::undoFollow($viewer, $remote['id']);
                    Delivery::queueToActor($viewer, $remote, $activity);
                }
            }
        }
        // Also remove the target's follow of viewer (blocked users can't follow you)
        $wasFollowedBy = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$targetId, $viewer['id']]);
        if ($wasFollowedBy) {
            DB::delete('follows', 'follower_id=? AND following_id=?', [$targetId, $viewer['id']]);
            if (!$wasFollowedBy['pending']) {
                DB::run('UPDATE users SET follower_count=MAX(0,follower_count-1) WHERE id=?', [$viewer['id']]);
                if ($remote) DB::run('UPDATE remote_actors SET following_count=MAX(0,following_count-1) WHERE id=?', [$targetId]);
                if ($local)  DB::run('UPDATE users SET following_count=MAX(0,following_count-1) WHERE id=?', [$targetId]);
            }
        }
        DB::delete('notifications', 'user_id=? AND from_acct_id=? AND type IN (?, ?)', [$viewer['id'], $targetId, 'follow', 'follow_request']);

        if ($remote) {
            Delivery::queueToActor($viewer, $remote, Builder::block($viewer, $remote['id']));
        }

        json_out($this->rel($viewer['id'], $p['id'], $targetId));
    }

    public function unblock(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:blocks']);
        [$local, $remote] = $this->resolve($p['id']);
        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : $p['id']);
        DB::delete('blocks', 'user_id=? AND target_id=?', [$viewer['id'], $targetId]);
        if ($remote) {
            Delivery::queueToActor($viewer, $remote, Builder::undoBlock($viewer, $remote['id']));
        }
        json_out($this->rel($viewer['id'], $p['id'], $targetId));
    }

    public function mute(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:mutes']);
        [$local, $remote] = $this->resolve($p['id']);
        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : $p['id']);
        DB::insertIgnore('mutes', ['id' => uuid(), 'user_id' => $viewer['id'], 'target_id' => $targetId, 'created_at' => now_iso()]);
        json_out($this->rel($viewer['id'], $p['id'], $targetId));
    }

    public function unmute(array $p): void
    {
        $viewer = require_auth(['follow', 'write', 'write:mutes']);
        [$local, $remote] = $this->resolve($p['id']);
        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : $p['id']);
        DB::delete('mutes', 'user_id=? AND target_id=?', [$viewer['id'], $targetId]);
        json_out($this->rel($viewer['id'], $p['id'], $targetId));
    }

    public function relationships(array $p): void
    {
        $viewer = require_auth();
        $rawIds = $_GET['id'] ?? $_GET['ids'] ?? $_GET['id[]'] ?? $_GET['ids[]'] ?? [];
        $ids    = is_array($rawIds) ? $rawIds : preg_split('/[,\s]+/', (string)$rawIds);
        $ids    = array_values(array_filter(array_map('strval', $ids ?: []), 'strlen'));
        $out    = array_map(fn($id) => $this->rel($viewer['id'], $id), $ids);
        json_out($out);
    }

    public function search(array $p): void
    {
        $viewer = authed_user();
        $viewerId = $viewer['id'] ?? null;
        $q = trim($_GET['q'] ?? '');
        if (!$q) { json_out([]); return; }
        $followingOnly = filter_var($_GET['following'] ?? false, FILTER_VALIDATE_BOOLEAN);
        if ($followingOnly && !$viewerId) { json_out([]); return; }
        $limit = max(1, min((int)($_GET['limit'] ?? 5), 40));
        $blockedDomains = StatusModel::blockedDomains($viewerId);

        // Escape LIKE wildcards so literal '%' and '_' in the query don't match unintended rows
        $qLike = '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $q) . '%';

        // Local users
        $localSql = "SELECT * FROM users WHERE (username LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\') AND is_suspended=0";
        $localParams = [$qLike, $qLike];
        if ($followingOnly) {
            $localSql .= " AND id IN (SELECT following_id FROM follows WHERE follower_id=? AND pending=0)";
            $localParams[] = $viewerId;
        }
        if ($viewerId) {
            $localSql .= " AND id NOT IN (SELECT target_id FROM blocks WHERE user_id=?)";
            $localSql .= " AND id NOT IN (SELECT target_id FROM mutes WHERE user_id=?)";
            $localParams[] = $viewerId;
            $localParams[] = $viewerId;
        }
        $localSql .= ' LIMIT ?';
        $localParams[] = $limit;
        $local = DB::all($localSql, $localParams);
        $out = array_map(fn($u) => UserModel::toMasto($u), $local);

        // Remote actors in cache
        if (str_contains($q, '@')) {
            [$un, $dom] = array_pad(explode('@', ltrim($q, '@'), 2), 2, '');
            if ($un && $dom) {
                $dom = strtolower($dom);
                if (is_local($dom)) {
                    $u = UserModel::byUsername($un);
                    if ($u) {
                        $isFollowed = !$followingOnly || (bool)DB::one(
                            'SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=0',
                            [$viewerId, $u['id']]
                        );
                        $hidden = $viewerId && (
                            DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=?', [$viewerId, $u['id']])
                            || DB::one('SELECT 1 FROM mutes WHERE user_id=? AND target_id=?', [$viewerId, $u['id']])
                        );
                        if (!$hidden && $isFollowed) $out[] = UserModel::toMasto($u);
                    }
                } elseif (!$viewerId || !in_array($dom, $blockedDomains, true)) {
                    $ra = RemoteActorModel::fetchByAcct($un, $dom);
                    if ($ra) {
                        $isFollowed = !$followingOnly || (bool)DB::one(
                            'SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=0',
                            [$viewerId, $ra['id']]
                        );
                        $hidden = $viewerId && (
                            DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=?', [$viewerId, $ra['id']])
                            || DB::one('SELECT 1 FROM mutes WHERE user_id=? AND target_id=?', [$viewerId, $ra['id']])
                            || in_array(strtolower((string)($ra['domain'] ?? '')), $blockedDomains, true)
                        );
                        if (!$hidden && $isFollowed) $out[] = UserModel::remoteToMasto($ra);
                    }
                }
            }
        } else {
            $remoteSql = "SELECT * FROM remote_actors
                 WHERE domain != ?
                   AND (username LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\')";
            $remoteParams = [AP_DOMAIN, $qLike, $qLike];
            if ($followingOnly) {
                $remoteSql .= ' AND id IN (SELECT following_id FROM follows WHERE follower_id=? AND pending=0)';
                $remoteParams[] = $viewerId;
            }
            if ($viewerId) {
                $remoteSql .= ' AND id NOT IN (SELECT target_id FROM blocks WHERE user_id=?)';
                $remoteSql .= ' AND id NOT IN (SELECT target_id FROM mutes WHERE user_id=?)';
                $remoteParams[] = $viewerId;
                $remoteParams[] = $viewerId;
            }
            if ($blockedDomains) {
                $remoteSql .= ' AND LOWER(domain) NOT IN (' . implode(',', array_fill(0, count($blockedDomains), '?')) . ')';
                array_push($remoteParams, ...$blockedDomains);
            }
            $remoteSql .= ' LIMIT ?';
            $remoteParams[] = $limit;
            $remote = DB::all($remoteSql, $remoteParams);
            foreach ($remote as $ra) $out[] = UserModel::remoteToMasto($ra);
        }

        $dedup = [];
        foreach ($out as $row) {
            $key = $row['uri'] ?? ($row['acct'] ?? $row['id']);
            if (!isset($dedup[$key])) $dedup[$key] = $row;
        }
        json_out(array_slice(array_values($dedup), 0, $limit));
    }

    // ── Helpers ──────────────────────────────────────────────

    /**
     * Resolve an account ID (local UUID or md5 of remote AP URL) to
     * [?localUser, ?remoteActor]. Exactly one will be non-null.
     */
    private function resolve(string $id): array
    {
        // Try local user by UUID
        $local = UserModel::byId($id);
        if ($local) {
            if (!empty($local['is_suspended'])) return [null, null];
            return [$local, null];
        }

        // Try remote actor by masto_id (md5 of AP URL, stored at upsert time)
        $remote = DB::one('SELECT * FROM remote_actors WHERE masto_id=?', [$id]);

        return [null, $remote ?: null];
    }

    /**
     * Build a relationship object.
     * $clientId = the masto_id the client knows (UUID for local, md5 for remote)
     * $internalId = the internal target ID used in DB (UUID for local, AP URL for remote)
     */
    private function rel(string $vid, string $clientId, ?string $internalId = null): array
    {
        // If internalId not provided, resolve it from clientId
        if ($internalId === null) {
            [$loc, $rem] = $this->resolve($clientId);
            $internalId = $loc ? $loc['id'] : ($rem ? $rem['id'] : $clientId);
        }

        // domain_blocking: verificar se o viewer bloqueou o domínio do actor remoto
        $domainBlocking = false;
        if (str_starts_with((string)$internalId, 'http')) {
            $ra = DB::one('SELECT domain FROM remote_actors WHERE id=?', [$internalId]);
            $candidates = $ra ? domain_and_parents((string)$ra['domain']) : [];
            if ($candidates) {
                $in = implode(',', array_fill(0, count($candidates), '?'));
                $domainBlocking = (bool)DB::one(
                    "SELECT 1 FROM user_domain_blocks WHERE user_id=? AND lower(domain) IN ($in)",
                    array_merge([$vid], $candidates)
                );
            }
        }

        $followRow = DB::one(
            'SELECT pending, notify, show_reblogs FROM follows WHERE follower_id=? AND following_id=?',
            [$vid, $internalId]
        );
        $activeFollow = $followRow && (int)$followRow['pending'] === 0;

        return [
            'id'                   => (string)$clientId,   // always the masto_id the client knows
            'following'            => (bool)$activeFollow,
            'showing_reblogs'      => $followRow ? (bool)$followRow['show_reblogs'] : false,
            'notifying'            => $activeFollow ? (bool)$followRow['notify'] : false,
            'languages'            => [],
            'followed_by'          => (bool)DB::one('SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=0', [$internalId, $vid]),
            'blocking'             => (bool)DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=?', [$vid, $internalId]),
            'blocked_by'           => (bool)DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=?', [$internalId, $vid]),
            'muting'               => (bool)DB::one('SELECT 1 FROM mutes WHERE user_id=? AND target_id=?', [$vid, $internalId]),
            'muting_notifications' => false,
            'requested'            => (bool)DB::one('SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=1', [$vid, $internalId]),
            'requested_by'         => (bool)DB::one('SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=1', [$internalId, $vid]),
            'domain_blocking'      => $domainBlocking,
            'endorsed'             => (bool)DB::one('SELECT 1 FROM account_endorsements WHERE user_id=? AND target_id=?', [$vid, $internalId]),
            'note'                 => (string)(DB::one('SELECT comment FROM account_notes WHERE user_id=? AND target_id=?', [$vid, $internalId])['comment'] ?? ''),
            'muting_expires_at'    => null,
        ];
    }

    // ── Pinning / notes on accounts (Mastodon compatibility) ──

    /**
     * GET /api/v1/accounts/:id/lists
     * Returns all lists of the authenticated user that contain the given account.
     * Used by Ivory and other clients for the "Add to list / Remove from list" UI.
     */
    public function accountLists(array $p): void
    {
        $user = require_auth('read');
        [$local, $remote] = $this->resolve($p['id']);
        $targetId = $local ? $local['id'] : ($remote ? $remote['id'] : null);
        if (!$targetId) err_out('Not found', 404);

        $rows = DB::all(
            'SELECT l.* FROM lists l
             JOIN list_accounts la ON la.list_id=l.id
             WHERE l.user_id=? AND la.account_id=?
             ORDER BY l.created_at ASC',
            [$user['id'], $targetId]
        );
        json_out(array_map(
            fn($l) => ['id' => $l['id'], 'title' => $l['title'], 'replies_policy' => 'list', 'exclusive' => false],
            $rows
        ));
    }

    public function pinAccount(array $p): void
    {
        $user = require_auth(['follow', 'write', 'write:follows']);
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);
        $targetId = $local ? $local['id'] : $remote['id'];
        if ($targetId === $user['id']) err_out('Cannot pin yourself', 422);

        $count = DB::count('account_endorsements', 'user_id=?', [$user['id']]);
        $already = (bool)DB::one('SELECT 1 FROM account_endorsements WHERE user_id=? AND target_id=?', [$user['id'], $targetId]);
        if (!$already && $count >= 4) err_out('Maximum number of endorsed accounts reached', 422);

        DB::insertIgnore('account_endorsements', [
            'id'         => uuid(),
            'user_id'    => $user['id'],
            'target_id'  => $targetId,
            'created_at' => now_iso(),
        ]);
        json_out($this->rel($user['id'], $p['id'], $targetId));
    }

    public function unpinAccount(array $p): void
    {
        $user = require_auth(['follow', 'write', 'write:follows']);
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);
        $targetId = $local ? $local['id'] : $remote['id'];
        DB::delete('account_endorsements', 'user_id=? AND target_id=?', [$user['id'], $targetId]);
        json_out($this->rel($user['id'], $p['id'], $targetId));
    }

    public function noteAccount(array $p): void
    {
        $user = require_auth(['follow', 'write', 'write:accounts']);
        $d = req_body();
        [$local, $remote] = $this->resolve($p['id']);
        if (!$local && !$remote) err_out('Not found', 404);
        $targetId = $local ? $local['id'] : $remote['id'];
        $comment = safe_str((string)($d['comment'] ?? $d['note'] ?? ''), 2000);
        $existing = DB::one('SELECT id FROM account_notes WHERE user_id=? AND target_id=?', [$user['id'], $targetId]);
        if ($existing) {
            DB::update('account_notes', ['comment' => $comment, 'updated_at' => now_iso()], 'user_id=? AND target_id=?', [$user['id'], $targetId]);
        } else {
            DB::insert('account_notes', [
                'id'         => uuid(),
                'user_id'    => $user['id'],
                'target_id'  => $targetId,
                'comment'    => $comment,
                'created_at' => now_iso(),
                'updated_at' => now_iso(),
            ]);
        }
        json_out($this->rel($user['id'], $p['id'], $targetId));
    }
}
