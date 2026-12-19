<?php
declare(strict_types=1);

namespace App\ActivityPub;

use App\Models\{DB, UserModel, StatusModel, RemoteActorModel, CryptoModel, PollModel, CollectionFeatureModel, QuoteAuthorizationModel};

class InboxProcessor
{
    private static function isCurrentInstanceActorUrl(string $url): bool
    {
        $parsed = parse_url($url);
        $host   = strtolower((string)($parsed['host'] ?? ''));
        if ($host === '' || !is_local($host)) return false;

        $baseParsed = parse_url((string)AP_BASE_URL);
        $baseScheme = strtolower((string)($baseParsed['scheme'] ?? 'https'));
        $baseHost   = strtolower((string)($baseParsed['host'] ?? ''));
        $basePort   = (int)($baseParsed['port'] ?? ($baseScheme === 'http' ? 80 : 443));
        $uriScheme  = strtolower((string)($parsed['scheme'] ?? $baseScheme));
        $uriPort    = (int)($parsed['port'] ?? ($uriScheme === 'http' ? 80 : 443));

        return $host === $baseHost && $uriScheme === $baseScheme && $uriPort === $basePort;
    }

    private static function isLegacyGhostBodySignatureCompatible(array $activity, string $actorId, string $type): bool
    {
        if (!in_array($type, ['Follow', 'Accept', 'Reject'], true)) return false;
        if ($actorId === '') return false;

        $signature = $activity['signature'] ?? null;
        if (!is_array($signature)) return false;
        if (($signature['type'] ?? '') !== 'RsaSignature2017') return false;

        $creator = trim((string)($signature['creator'] ?? ''));
        $created = trim((string)($signature['created'] ?? ''));
        $value   = trim((string)($signature['signatureValue'] ?? ''));
        if ($creator === '' || $created === '' || $value === '') return false;

        $expectedCreator = rtrim($actorId, '/') . '#main-key';
        if ($creator !== $expectedCreator) return false;

        $actorHost = strtolower((string)(parse_url($actorId, PHP_URL_HOST) ?? ''));
        $creatorHost = strtolower((string)(parse_url($creator, PHP_URL_HOST) ?? ''));
        if ($actorHost === '' || $actorHost !== $creatorHost) return false;

        $actorPath = (string)(parse_url($actorId, PHP_URL_PATH) ?? '');
        if (!str_contains($actorPath, '/.ghost/activitypub/')) return false;

        // The body signature fields are not verified cryptographically here (that
        // already failed above), so their presence proves nothing: anyone can write
        // them. Require proof from Ghost itself instead: the activity must be
        // published at its id, on the actor's origin, with the same actor, type
        // and object.
        $activityId = trim((string)($activity['id'] ?? ''));
        if ($activityId === '' || !self::urlHostMatches($activityId, $actorId)) return false;
        $origin = RemoteActorModel::httpGetDetailed(
            $activityId,
            'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json'
        );
        if (!$origin['ok'] || !is_array($origin['data'])) return false;
        $published = $origin['data'];
        if (($published['id'] ?? '') !== $activityId) return false;
        if (($published['type'] ?? '') !== $type) return false;
        if (!self::sameActorIdentity(self::apObjectId($published['actor'] ?? ''), $actorId)) return false;
        $objectId = self::apObjectId($activity['object'] ?? '');
        if ($objectId === '' || self::apObjectId($published['object'] ?? '') !== $objectId) return false;

        $createdTs = strtotime($created);
        if ($createdTs === false || abs(time() - $createdTs) > 43200) return false;

        return true;
    }

    private static function canonicalActorIdentity(string $url): string
    {
        $url = trim($url);
        if ($url === '') return '';
        $parts = parse_url($url);
        if (!is_array($parts) || empty($parts['host'])) {
            return rtrim($url, '/');
        }
        $scheme = strtolower((string)($parts['scheme'] ?? 'https'));
        $host = strtolower((string)$parts['host']);
        $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
        $path = rtrim((string)($parts['path'] ?? ''), '/');
        $query = isset($parts['query']) ? '?' . (string)$parts['query'] : '';
        return $scheme . '://' . $host . $port . $path . $query;
    }

    private static function sameActorIdentity(string $a, string $b): bool
    {
        $left = self::canonicalActorIdentity($a);
        $right = self::canonicalActorIdentity($b);
        return $left !== '' && $right !== '' && hash_equals($left, $right);
    }

    private static function canDeriveMissingActorFromSignature(string $type): bool
    {
        return in_array($type, ['FeatureRequest', 'QuoteRequest'], true);
    }

    private static function verifyActivityActorProof(array $activity, string $actorId): array
    {
        if ($actorId === '') {
            return ['ok' => false, 'type' => '', 'error' => 'activity_actor_missing', 'key_id' => '', 'actor_url' => ''];
        }

        if (CryptoModel::verifyObjectSignature($activity, $actorId)) {
            return ['ok' => true, 'type' => 'DataIntegrityProof', 'error' => '', 'key_id' => '', 'actor_url' => $actorId];
        }

        $rsa = CryptoModel::verifyRsaSignature2017Detailed($activity, $actorId);
        $rsa['type'] = 'RsaSignature2017';
        return $rsa;
    }

    private static function verifyForwardedObjectByOriginFetch(array $activity, string $actorId, string $signedActor): array
    {
        $activityType = (string)($activity['type'] ?? '');
        if (!in_array($activityType, ['Create', 'Update', 'Delete'], true)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'unsupported_activity_type'];
        }
        if ($actorId === '' || $signedActor === '') {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'missing_actor'];
        }
        if ($activityType === 'Delete') {
            return self::verifyForwardedDelete($activity, $actorId, $signedActor);
        }
        $forwarderAllowed = self::sameActorIdentity($actorId, $signedActor)
            || self::forwarderMayDeliverActivity($activity, $signedActor);
        $publicOriginCandidate = self::activityOrObjectIsPublic($activity);
        if (!$forwarderAllowed && !$publicOriginCandidate) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'http_signer_not_addressed_or_relay'];
        }

        $obj = $activity['object'] ?? null;
        if (!is_array($obj)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'create_object_not_inline'];
        }

        $objectType = (string)($obj['type'] ?? '');
        $objectId = trim((string)($obj['id'] ?? ''));

        $actorTypes = ['Person', 'Service', 'Application', 'Group', 'Organization'];
        if (($activity['type'] ?? '') === 'Update' && in_array($objectType, $actorTypes, true)) {
            if (!$forwarderAllowed) {
                return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'http_signer_not_addressed_or_relay'];
            }
            return self::verifyForwardedActorUpdateByOriginFetch($obj, $actorId, $objectId);
        }

        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        if (!in_array($objectType, $noteTypes, true)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'unsupported_object_type'];
        }
        if (!self::objectAttributedToMatchesActor($obj, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'object_attributed_to_mismatch'];
        }

        if ($objectId === '' || !self::urlHostMatches($objectId, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'object_not_on_actor_origin'];
        }

        $fetched = RemoteActorModel::httpGetDetailed(
            $objectId,
            'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json'
        );
        if (!$fetched['ok'] || !is_array($fetched['data'])) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_fetch_failed:' . (string)($fetched['error'] ?? ''),
                'url' => $objectId,
                'http_code' => (int)($fetched['http_code'] ?? 0),
            ];
        }

        $remote = $fetched['data'];
        if (!self::sameActorIdentity($objectId, (string)($remote['id'] ?? ''))) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_object_id_mismatch', 'url' => $objectId];
        }
        if (($remote['type'] ?? '') !== ($obj['type'] ?? '')) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_object_type_mismatch', 'url' => $objectId];
        }
        if (!self::objectAttributedToMatchesActor($remote, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_attributed_to_mismatch', 'url' => $objectId];
        }
        if (!$forwarderAllowed && !self::activityOrObjectIsPublic($remote)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_object_not_public_for_untrusted_forwarder', 'url' => $objectId];
        }
        if (!self::forwardedObjectMatchesOrigin($obj, $remote)) {
            if (($activity['type'] ?? '') === 'Update') {
                $activityProof = self::verifyForwardedUpdateByOriginActivity($obj, $actorId, $objectId);
                if (!empty($activityProof['ok'])) {
                    return $activityProof;
                }
            }
            return [
                'ok' => true,
                'type' => 'origin_fetch',
                'error' => '',
                'url' => $objectId,
                'object_replaced' => true,
                'note' => 'origin_current_version_used_after_content_mismatch',
                '_object' => $remote,
            ];
        }

        $result = ['ok' => true, 'type' => 'origin_fetch', 'error' => '', 'url' => $objectId];
        if (!$forwarderAllowed) {
            $result['note'] = 'public_origin_object_confirmed_for_untrusted_forwarder';
        }
        return $result;
    }

    /**
     * True only when the origin server states that the resource is gone:
     * HTTP 404 or 410, or a Tombstone with the same id. Network errors and
     * any other answer count as "not confirmed".
     */
    private static function originConfirmsGone(string $url): bool
    {
        if ($url === '' || !RemoteActorModel::isSafeUrl($url)) return false;
        $fetched = RemoteActorModel::httpGetDetailed(
            $url,
            'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json'
        );
        $code = (int)($fetched['http_code'] ?? 0);
        if (!$fetched['ok']) {
            return $code === 404 || $code === 410;
        }
        $data = $fetched['data'];
        return is_array($data)
            && ($data['type'] ?? '') === 'Tombstone'
            && self::sameActorIdentity((string)($data['id'] ?? ''), $url);
    }

    private static function verifyForwardedDelete(array $activity, string $actorId, string $signedActor): array
    {
        if (!self::sameActorIdentity($actorId, $signedActor)
            && !self::forwarderMayDeliverActivity($activity, $signedActor)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'http_signer_not_addressed_or_relay'];
        }

        $obj = $activity['object'] ?? null;
        $objectId = '';
        if (is_string($obj)) {
            $objectId = trim($obj);
        } elseif (is_array($obj)) {
            $objectId = trim((string)($obj['id'] ?? ''));
        }

        if ($objectId === '') {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'delete_object_id_missing'];
        }
        if (!self::sameActorIdentity($objectId, $actorId) && !self::urlHostMatches($objectId, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'delete_object_not_on_actor_origin', 'url' => $objectId];
        }
        // This path is only reached when the activity is not validly signed by its
        // actor (a forwarder signed it, or the signature failed on a retry), so the
        // activity itself proves nothing: being addressed is not the same as being
        // allowed to delete. Only act when the origin confirms the object is gone.
        if (!self::originConfirmsGone($objectId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'delete_object_still_exists_at_origin', 'url' => $objectId];
        }

        return [
            'ok' => true,
            'type' => 'origin_fetch',
            'error' => '',
            'url' => $objectId,
            'note' => 'forwarded_delete_confirmed',
        ];
    }

    private static function verifyForwardedUpdateByOriginActivity(array $receivedObj, string $actorId, string $objectId): array
    {
        $activityUrl = self::originActivityUrlForObject($objectId);
        if ($activityUrl === '') {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_activity_url_unavailable', 'url' => $objectId];
        }

        $fetched = RemoteActorModel::httpGetDetailed(
            $activityUrl,
            'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json'
        );
        if (!$fetched['ok'] || !is_array($fetched['data'])) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_fetch_failed:' . (string)($fetched['error'] ?? ''),
                'url' => $objectId,
                'activity_url' => $activityUrl,
                'http_code' => (int)($fetched['http_code'] ?? 0),
            ];
        }

        $originActivity = $fetched['data'];
        if (!in_array((string)($originActivity['type'] ?? ''), ['Create', 'Update'], true)) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_type_mismatch',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }
        $originActor = is_string($originActivity['actor'] ?? null)
            ? $originActivity['actor']
            : (string)($originActivity['actor']['id'] ?? '');
        if (!self::sameActorIdentity($originActor, $actorId)) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_actor_mismatch',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }

        $originObj = $originActivity['object'] ?? null;
        if (!is_array($originObj)) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_object_not_inline',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }
        if (!self::sameActorIdentity($objectId, (string)($originObj['id'] ?? ''))) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_object_id_mismatch',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }
        if (($originObj['type'] ?? '') !== ($receivedObj['type'] ?? '')) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_object_type_mismatch',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }
        if (!self::objectAttributedToMatchesActor($originObj, $actorId)) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_activity_attributed_to_mismatch',
                'url' => $objectId,
                'activity_url' => $activityUrl,
            ];
        }

        if (!self::forwardedObjectMatchesOrigin($receivedObj, $originObj)) {
            return [
                'ok' => true,
                'type' => 'origin_fetch',
                'error' => '',
                'url' => $objectId,
                'activity_url' => $activityUrl,
                'object_replaced' => true,
                'note' => 'origin_activity_current_version_used_after_content_mismatch',
                '_object' => $originObj,
            ];
        }

        return [
            'ok' => true,
            'type' => 'origin_fetch',
            'error' => '',
            'url' => $objectId,
            'activity_url' => $activityUrl,
            'note' => 'origin_activity_object_matched',
            '_object' => $originObj,
        ];
    }

    private static function verifyForwardedActorUpdateByOriginFetch(array $receivedObj, string $actorId, string $objectId): array
    {
        if ($objectId === '' || !self::sameActorIdentity($objectId, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'actor_update_object_id_mismatch'];
        }
        if (!self::urlHostMatches($objectId, $actorId)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'actor_update_not_on_actor_origin', 'url' => $objectId];
        }

        $fetched = RemoteActorModel::httpGetDetailed(
            $objectId,
            'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json'
        );
        if (!$fetched['ok'] || !is_array($fetched['data'])) {
            return [
                'ok' => false,
                'type' => 'origin_fetch',
                'error' => 'origin_actor_fetch_failed:' . (string)($fetched['error'] ?? ''),
                'url' => $objectId,
                'http_code' => (int)($fetched['http_code'] ?? 0),
            ];
        }

        $remote = $fetched['data'];
        if (!self::sameActorIdentity($actorId, (string)($remote['id'] ?? ''))) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_actor_id_mismatch', 'url' => $objectId];
        }

        $actorTypes = ['Person', 'Service', 'Application', 'Group', 'Organization'];
        if (!in_array((string)($remote['type'] ?? ''), $actorTypes, true)) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_actor_type_mismatch', 'url' => $objectId];
        }
        if (($receivedObj['type'] ?? '') !== ($remote['type'] ?? '')) {
            return ['ok' => false, 'type' => 'origin_fetch', 'error' => 'origin_actor_update_type_mismatch', 'url' => $objectId];
        }

        return [
            'ok' => true,
            'type' => 'origin_fetch',
            'error' => '',
            'url' => $objectId,
            'note' => 'origin_actor_object_confirmed',
            '_object' => $remote,
        ];
    }

    private static function originActivityUrlForObject(string $objectId): string
    {
        $parts = parse_url($objectId);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) return '';
        if (!in_array(strtolower((string)$parts['scheme']), ['http', 'https'], true)) return '';

        $path = rtrim((string)($parts['path'] ?? ''), '/');
        if ($path === '') return '';
        $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
        $query = isset($parts['query']) ? '?' . (string)$parts['query'] : '';
        return strtolower((string)$parts['scheme']) . '://' . strtolower((string)$parts['host']) . $port . $path . '/activity' . $query;
    }

    private static function originObjectIsAtLeastAsNew(array $origin, array $received): bool
    {
        $receivedTs = self::apObjectVersionTimestamp($received);
        $originTs = self::apObjectVersionTimestamp($origin);
        if ($receivedTs === null || $originTs === null) return false;
        return $originTs >= $receivedTs;
    }

    private static function apObjectVersionTimestamp(array $obj): ?int
    {
        foreach (['updated', 'published'] as $field) {
            $raw = self::apStr($obj[$field] ?? '');
            if ($raw === '') continue;
            $ts = strtotime($raw);
            if ($ts !== false) return $ts;
        }
        return null;
    }

    private static function isRetryReplaySignatureFailure(array $requestMeta, array $httpSigResult): bool
    {
        if (trim((string)($requestMeta['retry_of'] ?? '')) === '') return false;
        $error = (string)($httpSigResult['error'] ?? '');
        if (in_array($error, ['digest_mismatch', 'content_digest_mismatch'], true)) return true;
        if (str_starts_with($error, 'signed_header_missing:')) return true;
        return false;
    }

    private static function originFetchProofDebug(array $originProof): array
    {
        unset($originProof['_object']);
        return $originProof;
    }

    private static function urlHostMatches(string $url, string $otherUrl): bool
    {
        $host = strtolower((string)(parse_url($url, PHP_URL_HOST) ?? ''));
        $otherHost = strtolower((string)(parse_url($otherUrl, PHP_URL_HOST) ?? ''));
        return $host !== '' && $host === $otherHost;
    }

    private static function forwarderMayDeliverActivity(array $activity, string $signedActor): bool
    {
        if (DB::one("SELECT 1 FROM relay_subscriptions WHERE actor_url=? AND status='accepted' LIMIT 1", [$signedActor])) {
            return true;
        }
        foreach (self::activityAddressedActorIds($activity) as $recipient) {
            if (self::sameActorIdentity($recipient, $signedActor)) return true;
        }
        if (self::activityReferencesActorOrigin($activity, $signedActor)) {
            return true;
        }
        return false;
    }

    private static function activityTargetsCurrentInstance(array $activity): bool
    {
        $urls = [];
        $collect = static function (mixed $value) use (&$urls): void {
            if (is_string($value)) {
                $urls[] = $value;
                return;
            }
            if (!is_array($value)) return;
            $items = array_is_list($value) ? $value : [$value];
            foreach ($items as $item) {
                if (is_string($item)) {
                    $urls[] = $item;
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $urls[] = $item['id'];
                }
            }
        };

        foreach (['id', 'actor', 'object', 'target', 'origin', 'instrument'] as $field) {
            $collect($activity[$field] ?? null);
        }
        foreach (self::activityAddressedActorIds($activity) as $url) {
            $collect($url);
        }
        foreach (self::activityReferenceUrls($activity) as $url) {
            $collect($url);
        }

        $obj = $activity['object'] ?? null;
        if (is_array($obj)) {
            foreach (['id', 'actor', 'attributedTo', 'inReplyTo', 'quote', 'quoteUri', 'quoteUrl', '_misskey_quote', 'url'] as $field) {
                $collect($obj[$field] ?? null);
            }
        }

        foreach (array_unique($urls) as $url) {
            if (preg_match('#^https?://#i', $url) === 1 && self::isCurrentInstanceActorUrl($url)) {
                return true;
            }
        }
        return false;
    }

    private static function forwardedActivityHasExpectedActorShape(array $activity, string $actorId): bool
    {
        $type = (string)($activity['type'] ?? '');
        $obj = $activity['object'] ?? null;

        if ($type === 'Delete') {
            $objectId = is_string($obj) ? trim($obj) : (is_array($obj) ? trim((string)($obj['id'] ?? '')) : '');
            return $objectId !== ''
                && (self::sameActorIdentity($objectId, $actorId) || self::urlHostMatches($objectId, $actorId));
        }

        if (!is_array($obj)) return false;

        $objectId = trim((string)($obj['id'] ?? ''));
        $actorTypes = ['Person', 'Service', 'Application', 'Group', 'Organization'];
        if ($type === 'Update' && in_array((string)($obj['type'] ?? ''), $actorTypes, true)) {
            return $objectId !== ''
                && self::sameActorIdentity($objectId, $actorId)
                && self::urlHostMatches($objectId, $actorId);
        }

        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        return in_array((string)($obj['type'] ?? ''), $noteTypes, true)
            && $objectId !== ''
            && self::urlHostMatches($objectId, $actorId)
            && self::objectAttributedToMatchesActor($obj, $actorId);
    }

    private static function shouldSoftIgnoreUnverifiedForwardedActivity(array $activity, string $actorId, string $signedActor): bool
    {
        if ($actorId === '' || $signedActor === '') return false;
        if (self::sameActorIdentity($actorId, $signedActor)) return false;
        if (!in_array((string)($activity['type'] ?? ''), ['Create', 'Update', 'Delete'], true)) return false;
        if (self::activityTargetsCurrentInstance($activity)) return false;
        if (!self::activityOrObjectIsPublic($activity) && !self::forwarderMayDeliverActivity($activity, $signedActor)) return false;

        return self::forwardedActivityHasExpectedActorShape($activity, $actorId);
    }

    private static function activityReferencesActorOrigin(array $activity, string $signedActor): bool
    {
        $signedHost = strtolower((string)(parse_url($signedActor, PHP_URL_HOST) ?? ''));
        if ($signedHost === '') return false;

        foreach (self::activityReferenceUrls($activity) as $url) {
            $host = strtolower((string)(parse_url($url, PHP_URL_HOST) ?? ''));
            if ($host !== '' && $host === $signedHost) return true;
        }
        return false;
    }

    private static function activityOrObjectIsPublic(array $activity): bool
    {
        foreach (['to', 'cc', 'bto', 'bcc', 'audience'] as $field) {
            if (self::recipientValueIncludesPublic($activity[$field] ?? null)) return true;
        }

        $obj = $activity['object'] ?? null;
        if (is_array($obj)) {
            foreach (['to', 'cc', 'bto', 'bcc', 'audience'] as $field) {
                if (self::recipientValueIncludesPublic($obj[$field] ?? null)) return true;
            }
        }

        return false;
    }

    private static function recipientValueIncludesPublic(mixed $value): bool
    {
        $publicAliases = [
            'https://www.w3.org/ns/activitystreams#Public',
            'as:Public',
            'Public',
        ];
        $items = is_array($value) && array_is_list($value) ? $value : [$value];
        foreach ($items as $item) {
            $id = '';
            if (is_string($item)) {
                $id = $item;
            } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                $id = $item['id'];
            }
            if ($id !== '' && in_array($id, $publicAliases, true)) return true;
        }
        return false;
    }

    /**
     * @return list<string>
     */
    private static function activityReferenceUrls(array $activity): array
    {
        $urls = [];
        $collect = static function (mixed $value) use (&$urls): void {
            if (is_string($value)) {
                $urls[] = $value;
                return;
            }
            if (!is_array($value)) return;
            $items = array_is_list($value) ? $value : [$value];
            foreach ($items as $item) {
                if (is_string($item)) {
                    $urls[] = $item;
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $urls[] = $item['id'];
                }
            }
        };

        foreach (['inReplyTo', 'quote', 'quoteUri', 'quoteUrl', '_misskey_quote'] as $field) {
            $collect($activity[$field] ?? null);
        }

        $obj = $activity['object'] ?? null;
        if (is_array($obj)) {
            foreach (['inReplyTo', 'quote', 'quoteUri', 'quoteUrl', '_misskey_quote'] as $field) {
                $collect($obj[$field] ?? null);
            }
        }

        return array_values(array_unique(array_filter(
            $urls,
            static fn (string $url): bool => preg_match('#^https?://#i', $url) === 1
        )));
    }

    /**
     * @return list<string>
     */
    private static function activityAddressedActorIds(array $activity): array
    {
        $ids = [];
        $collect = static function (mixed $value) use (&$ids): void {
            if (is_string($value)) {
                $ids[] = $value;
                return;
            }
            if (!is_array($value)) return;
            $items = array_is_list($value) ? $value : [$value];
            foreach ($items as $item) {
                if (is_string($item)) {
                    $ids[] = $item;
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $ids[] = $item['id'];
                }
            }
        };

        foreach (['to', 'cc', 'bto', 'bcc', 'audience'] as $field) {
            $collect($activity[$field] ?? null);
        }

        $obj = $activity['object'] ?? null;
        if (is_array($obj)) {
            foreach (['to', 'cc', 'bto', 'bcc', 'audience'] as $field) {
                $collect($obj[$field] ?? null);
            }
            foreach (self::apList($obj['tag'] ?? []) as $tag) {
                if (!is_array($tag)) continue;
                $type = (string)($tag['type'] ?? '');
                if ($type !== 'Mention') continue;
                $href = trim((string)($tag['href'] ?? ($tag['id'] ?? '')));
                if ($href !== '') $ids[] = $href;
            }
        }

        return array_values(array_unique($ids));
    }

    private static function forwardedObjectMatchesOrigin(array $received, array $origin): bool
    {
        foreach (['content', 'summary', 'published', 'updated', 'inReplyTo'] as $field) {
            if (array_key_exists($field, $received)
                && array_key_exists($field, $origin)
                && self::apStr($received[$field] ?? '') !== self::apStr($origin[$field] ?? '')) {
                return false;
            }
        }

        $receivedContentMap = $received['contentMap'] ?? null;
        $originContentMap = $origin['contentMap'] ?? null;
        if (is_array($receivedContentMap) && is_array($originContentMap)
            && json_encode($receivedContentMap) !== json_encode($originContentMap)) {
            return false;
        }

        return true;
    }

    private static function findRemoteNotification(string $userId, string $fromAcctId, string $type, ?string $statusId = null): ?array
    {
        return DB::one(
            'SELECT * FROM notifications WHERE user_id=? AND from_acct_id=? AND type=? AND ' .
            ($statusId === null ? 'status_id IS NULL' : 'status_id=?') . ' LIMIT 1',
            $statusId === null
                ? [$userId, $fromAcctId, $type]
                : [$userId, $fromAcctId, $type, $statusId]
        );
    }

    private static function insertRemoteNotification(string $userId, string $fromAcctId, string $type, ?string $statusId, ?string $createdAt = null): void
    {
        if (self::findRemoteNotification($userId, $fromAcctId, $type, $statusId)) return;
        DB::insertIgnore('notifications', [
            'id'           => flake_id_at($createdAt),
            'user_id'      => $userId,
            'from_acct_id' => $fromAcctId,
            'type'         => $type,
            'status_id'    => $statusId,
            'read_at'      => null,
            'created_at'   => $createdAt ?: now_iso(),
        ]);
    }

    private static function refreshRemoteNotification(string $userId, string $fromAcctId, string $type, ?string $statusId, ?string $createdAt = null): void
    {
        $existing = self::findRemoteNotification($userId, $fromAcctId, $type, $statusId);
        if (!$existing) {
            self::insertRemoteNotification($userId, $fromAcctId, $type, $statusId, $createdAt);
            return;
        }
        DB::update('notifications', [
            'created_at' => $createdAt ?: now_iso(),
            'read_at'    => null,
        ], 'id=?', [$existing['id']]);
    }

    private static function reconcileRepliesForParent(string $statusId, string $statusUri, string $ownerId): void
    {
        if ($statusUri !== '') {
            DB::run(
                'UPDATE statuses
                 SET reply_to_id=?, reply_to_uid=?
                 WHERE reply_to_id=?',
                [$statusId, $ownerId, $statusUri]
            );
        }
        $count = (int)(DB::one(
            'SELECT COUNT(*) n FROM statuses WHERE reply_to_id IN (?, ?)',
            [$statusId, $statusUri]
        )['n'] ?? 0);
        DB::run('UPDATE statuses SET reply_count=? WHERE id=?', [$count, $statusId]);
    }

    private static function processBatch(array $activities, array $headers, string $method, string $path, string $rawBody = '', array $requestMeta = []): bool
    {
        $acceptedAny = false;
        $processedAny = false;

        foreach ($activities as $item) {
            if (!is_array($item) || array_is_list($item)) {
                continue;
            }
            $processedAny = true;
            if (self::process($item, $headers, $method, $path, $rawBody, $requestMeta)) {
                $acceptedAny = true;
            }
        }

        if (!$processedAny) {
            self::log('', '', $activities, 'Activity batch has no processable activities', $headers, [
                'request' => ['method' => $method, 'path' => $path],
            ], $requestMeta);
        }

        return $acceptedAny;
    }

    public static function process(array $activity, array $headers, string $method, string $path, string $rawBody = '', array $requestMeta = []): bool
    {
        if (array_is_list($activity)) {
            return self::processBatch($activity, $headers, $method, $path, $rawBody, $requestMeta);
        }

        $type    = (string)($activity['type'] ?? '');
        $actorId = is_string($activity['actor'] ?? null)
            ? trim($activity['actor'])
            : (is_string($activity['actor']['id'] ?? null) ? trim($activity['actor']['id']) : '');
        $requestMeta = self::normalizeRequestMeta($requestMeta, $method, $path, $headers);
        $activityForDispatch = $activity;

        // ── 1. Domain block check ─────────────────────────────
        if ($actorId) {
            $domain = parse_url($actorId, PHP_URL_HOST) ?? '';
            if ($domain && is_domain_blocked($domain)) {
                // Silently ignore activities from blocked domains
                return false;
            }
        }

        // ── 2. HTTP Signature verification ───────────────────
        $sigError = '';
        $obj      = $activity['object'] ?? '';
        $objId    = is_string($obj) ? trim($obj) : (is_array($obj) ? trim((string)($obj['id'] ?? '')) : '');

        // Account-level Delete: actor == object (tombstone). The deleted actor's key
        // endpoint returns 404, so normal verification always fails. This is the classic
        // ActivityPub tombstone problem — all major implementations accept these.
        // A forged account-Delete would remove the actor's follows and posts, so it is
        // only accepted without a valid signature when the actor's server confirms it.
        $isAccountDelete = ($type === 'Delete' && $objId !== '' && self::sameActorIdentity($objId, $actorId));

        $hasHttpSignature = !empty($headers['signature']);
        $httpSigResult    = $hasHttpSignature
            ? CryptoModel::verifyIncomingDetailed($headers, $method, $path, $rawBody, $actorId)
            : ['ok' => false, 'error' => '', 'key_id' => '', 'actor_url' => '', 'algorithm' => '', 'headers' => ''];
        $httpSigOk        = (bool)$httpSigResult['ok'];
        $proofSigOk       = false;
        $acceptedSigDebug = [];
        $skipDispatchAfterLog = false;

        if ($hasHttpSignature) {
            if (!$httpSigOk) {
                $proofSigOk = CryptoModel::verifyObjectSignature($activity, $actorId);
                if ($proofSigOk) {
                    $sigError = '';
                } else {
                    $rsaSigResult = CryptoModel::verifyRsaSignature2017Detailed($activity, $actorId);
                    if ($rsaSigResult['ok']) {
                        $proofSigOk = true;
                        $sigError = '';
                    } elseif (self::isLegacyGhostBodySignatureCompatible($activity, $actorId, (string)$type)) {
                        $sigError = '';
                    } elseif (self::isRetryReplaySignatureFailure($requestMeta, $httpSigResult)) {
                        $signedActor = trim((string)($httpSigResult['actor_url'] ?? ''));
                        $originProof = self::verifyForwardedObjectByOriginFetch($activity, $actorId, $signedActor);
                        if (!empty($originProof['ok'])) {
                            if (is_array($originProof['_object'] ?? null)) {
                                $activityForDispatch['object'] = $originProof['_object'];
                            }
                            $originProofDebug = self::originFetchProofDebug($originProof);
                            $proofSigOk = true;
                            $sigError = '';
                            $acceptedSigDebug = [
                                'request' => ['method' => $method, 'path' => $path],
                                'http_signature' => $httpSigResult,
                                'rsa_signature' => $rsaSigResult,
                                'origin_fetch_proof' => $originProofDebug,
                                'signed_actor' => $signedActor,
                            ];
                        } else {
                            $originProofDebug = self::originFetchProofDebug($originProof);
                            if (self::shouldSoftIgnoreUnverifiedForwardedActivity($activity, $actorId, $signedActor)) {
                                $skipDispatchAfterLog = true;
                                $sigError = '';
                                $acceptedSigDebug = [
                                    'request' => ['method' => $method, 'path' => $path],
                                    'http_signature' => $httpSigResult,
                                    'rsa_signature' => $rsaSigResult,
                                    'origin_fetch_proof' => $originProofDebug,
                                    'signed_actor' => $signedActor,
                                    'forwarded_fallback' => [
                                        'ok' => true,
                                        'mode' => 'ignored_unverified_public_forward',
                                        'reason' => 'not_targeted_at_local_instance',
                                    ],
                                ];
                            } else {
                                self::log($actorId, $type, $activity, 'HTTP Signature retry digest mismatch and origin fetch proof is invalid', $headers, [
                                    'request' => ['method' => $method, 'path' => $path],
                                    'http_signature' => $httpSigResult,
                                    'rsa_signature' => $rsaSigResult,
                                    'origin_fetch_proof' => $originProofDebug,
                                    'signed_actor' => $signedActor,
                                ], $requestMeta);
                                return false;
                            }
                        }
                    } elseif ($isAccountDelete && self::originConfirmsGone($actorId)) {
                        // Verification failed because the actor is gone, and its server
                        // confirms it. Log without error so it doesn't flood the error list.
                        $sigError = '';
                    } elseif ($type === 'Delete' && !$isAccountDelete && !CryptoModel::fetchPublicKey($actorId)
                        && self::originConfirmsGone($objId)) {
                    // Post-Delete from an actor whose key can no longer be fetched
                    // (account deleted on their server). Mastodon sends individual post
                    // Tombstones after the account Delete, by which point the key is gone.
                    // The post's own server must confirm that it is gone.
                    $sigError = '';
                    } else {
                    $detail = trim((string)($httpSigResult['error'] ?? ''));
                    $algo = trim((string)($httpSigResult['algorithm'] ?? ''));
                    $headersList = trim((string)($httpSigResult['headers'] ?? ''));
                    $sigError = 'HTTP Signature verification failed';
                    if ($detail !== '') $sigError .= ' [' . $detail . ']';
                    $rsaDetail = trim((string)($rsaSigResult['error'] ?? ''));
                    if ($rsaDetail !== '') $sigError .= ' rsa=' . $rsaDetail;
                    if ($algo !== '') $sigError .= ' alg=' . $algo;
                    if ($headersList !== '') $sigError .= ' headers=' . $headersList;
                    self::log($actorId, $type, $activity, $sigError, $headers, [
                        'request' => ['method' => $method, 'path' => $path],
                        'http_signature' => $httpSigResult,
                        'rsa_signature' => $rsaSigResult,
                    ], $requestMeta);
                    return false;
                    }
                }
            }
        } else {
            $proofSigOk = CryptoModel::verifyObjectSignature($activity, $actorId);
            if ($proofSigOk) {
                $sigError = '';
            } else {
                $rsaSigResult = CryptoModel::verifyRsaSignature2017Detailed($activity, $actorId);
                if ($rsaSigResult['ok']) {
                $proofSigOk = true;
                $sigError = '';
                } elseif (self::isLegacyGhostBodySignatureCompatible($activity, $actorId, (string)$type)) {
                $sigError = '';
                } elseif (!$isAccountDelete || !self::originConfirmsGone($actorId)) {
                // Unsigned requests are only tolerated for actor tombstones that the actor's
                // own server confirms. Otherwise anyone could forge an account Delete and
                // remove the follows and posts of an account that still exists.
                $sigError = 'Missing HTTP Signature — rejected';
                $rsaDetail = trim((string)($rsaSigResult['error'] ?? ''));
                if ($rsaDetail !== '') $sigError .= ' rsa=' . $rsaDetail;
                self::log($actorId, $type, $activity, $sigError, $headers, [
                    'request' => ['method' => $method, 'path' => $path],
                    'rsa_signature' => $rsaSigResult,
                ], $requestMeta);
                return false;
                } else {
                $sigError = '';
                }
            }
        }

        if ($httpSigOk) {
            $signedActor = trim((string)($httpSigResult['actor_url'] ?? ''));
            if ($actorId === '') {
                if ($signedActor !== '' && self::canDeriveMissingActorFromSignature((string)$type)) {
                    // Mastodon's FeatureRequest activities omit `actor`; only this
                    // activity type may promote the verified signer into actorId.
                    $actorId = $signedActor;
                } else {
                    self::log($actorId, $type, $activity, 'HTTP Signature verified but activity actor is missing', $headers, [
                        'request' => ['method' => $method, 'path' => $path],
                        'http_signature' => $httpSigResult,
                    ], $requestMeta);
                    return false;
                }
            } elseif ($signedActor !== '' && !self::sameActorIdentity($actorId, $signedActor)) {
                $actorProof = self::verifyActivityActorProof($activity, $actorId);
                if (empty($actorProof['ok'])) {
                    $originProof = self::verifyForwardedObjectByOriginFetch($activity, $actorId, $signedActor);
                    if (!empty($originProof['ok'])) {
                        if (is_array($originProof['_object'] ?? null)) {
                            $activityForDispatch['object'] = $originProof['_object'];
                        }
                        $originProofDebug = self::originFetchProofDebug($originProof);
                        $proofSigOk = true;
                        $acceptedSigDebug = [
                            'request' => ['method' => $method, 'path' => $path],
                            'http_signature' => $httpSigResult,
                            'activity_actor_proof' => $actorProof,
                            'origin_fetch_proof' => $originProofDebug,
                            'signed_actor' => $signedActor,
                        ];
                    } else {
                        $originProofDebug = self::originFetchProofDebug($originProof);
                        if (self::shouldSoftIgnoreUnverifiedForwardedActivity($activity, $actorId, $signedActor)) {
                            $skipDispatchAfterLog = true;
                            $acceptedSigDebug = [
                                'request' => ['method' => $method, 'path' => $path],
                                'http_signature' => $httpSigResult,
                                'activity_actor_proof' => $actorProof,
                                'origin_fetch_proof' => $originProofDebug,
                                'signed_actor' => $signedActor,
                                'forwarded_fallback' => [
                                    'ok' => true,
                                    'mode' => 'ignored_unverified_public_forward',
                                    'reason' => 'not_targeted_at_local_instance',
                                ],
                            ];
                        } else {
                            self::log($actorId, $type, $activity, 'HTTP Signature signer does not match activity actor and activity actor proof is invalid', $headers, [
                                'request' => ['method' => $method, 'path' => $path],
                                'http_signature' => $httpSigResult,
                                'activity_actor_proof' => $actorProof,
                                'origin_fetch_proof' => $originProofDebug,
                                'signed_actor' => $signedActor,
                            ], $requestMeta);
                            return false;
                        }
                    }
                }

                if (empty($acceptedSigDebug)) {
                    $proofSigOk = true;
                    $acceptedSigDebug = [
                        'request' => ['method' => $method, 'path' => $path],
                        'http_signature' => $httpSigResult,
                        'activity_actor_proof' => $actorProof,
                        'signed_actor' => $signedActor,
                    ];
                }
            }
        }

        if ($actorId === '') {
            self::log($actorId, $type, $activity, 'Activity actor is missing after signature verification', $headers, [
                'request' => ['method' => $method, 'path' => $path],
                'http_signature' => $httpSigResult,
            ], $requestMeta);
            return false;
        }

        if ($actorId) {
            $domain = parse_url($actorId, PHP_URL_HOST) ?? '';
            if ($domain && is_domain_blocked($domain)) {
                return false;
            }
        }

        // ── 3. Log ────────────────────────────────────────────
        self::log(
            $actorId,
            $type,
            $activity,
            $sigError,
            $headers,
            $acceptedSigDebug,
            $requestMeta,
            $skipDispatchAfterLog ? 'ignored' : ''
        );
        if ($skipDispatchAfterLog) {
            return true;
        }

        // ── 4. Ensure actor is cached ────────────────────────
        if ($actorId) RemoteActorModel::fetch($actorId);

        // ── 5. Dispatch ───────────────────────────────────────
        return match ($type) {
            'Create'   => self::onCreate($activityForDispatch, $actorId),
            'Update'   => self::onUpdate($activityForDispatch, $actorId),
            'Delete'   => self::onDelete($activityForDispatch, $actorId),
            'Follow'   => self::onFollow($activityForDispatch, $actorId),
            'FeatureRequest' => self::onFeatureRequest($activityForDispatch, $actorId),
            'QuoteRequest' => self::onQuoteRequest($activityForDispatch, $actorId),
            'Undo'     => self::onUndo($activityForDispatch, $actorId),
            'Accept'   => self::onAccept($activityForDispatch, $actorId),
            'Reject'   => self::onReject($activityForDispatch, $actorId),
            'Like'     => self::onLike($activityForDispatch, $actorId),
            'Announce' => self::onAnnounce($activityForDispatch, $actorId),
            'Move'     => self::onMove($activityForDispatch, $actorId),
            default    => true,
        };
    }

    // ── Handlers ─────────────────────────────────────────────

    /**
     * Replays a QuoteRequest that was already accepted into inbox_log before
     * QuoteRequest dispatch existed. This deliberately bypasses HTTP-signature
     * freshness, so callers must only pass previously accepted/trusted log rows.
     */
    public static function processTrustedLoggedQuoteRequest(array $activity, string $actorId): bool
    {
        if ((string)($activity['type'] ?? '') !== 'QuoteRequest') return false;
        $activityActor = is_string($activity['actor'] ?? null)
            ? trim((string)$activity['actor'])
            : (is_string($activity['actor']['id'] ?? null) ? trim((string)$activity['actor']['id']) : '');
        $actorId = trim($actorId) !== '' ? trim($actorId) : $activityActor;
        if ($actorId === '') return false;
        if ($activityActor !== '' && !self::sameActorIdentity($actorId, $activityActor)) return false;

        return self::onQuoteRequest($activity, $actorId);
    }

    private static function onCreate(array $a, string $actorId): bool
    {
        $obj = $a['object'] ?? null;
        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        if (!is_array($obj) || !in_array($obj['type'] ?? '', $noteTypes, true)) return true;

        $uri = $obj['id'] ?? '';
        if (!$uri) return true;
        if (!self::objectAttributedToMatchesActor($obj, $actorId)) {
            self::log($actorId, 'Create-rejected', $a, 'object attributedTo does not match actor');
            return false;
        }
        if (!is_string($uri) || !self::urlHostMatches($uri, $actorId)) {
            // A note must live on its author's server; otherwise an actor could claim
            // ids on other servers and block the real notes that later use them.
            self::log($actorId, 'Create-rejected', $a, 'object id is not on the actor host');
            return false;
        }

        if (self::onPollVoteCreate($obj, $actorId)) {
            return true;
        }

        $existing = StatusModel::byUri($uri);
        if ($existing) {
            if ((int)($existing['local'] ?? 0) === 1) {
                // Ignore self-looped Create/Question deliveries for our own local posts.
                // They can arrive back through relays or unusual federation paths and would
                // overwrite plain-text local content with HTML plus disturb poll vote state.
                return true;
            }
            // Threads (and some servers) re-send Create with the same id for edits
            $now = now_iso();
            $newContent = self::apExtractContent($obj);
            $oldParent = null;
            $oldReplyToId = (string)($existing['reply_to_id'] ?? '');
            if ($oldReplyToId !== '') {
                $oldParent = StatusModel::byId($oldReplyToId);
                if (!$oldParent && str_starts_with($oldReplyToId, 'http')) {
                    $oldParent = StatusModel::byUri($oldReplyToId);
                }
            }

            $replyToId  = null;
            $replyToUid = null;
            $inReplyTo  = $obj['inReplyTo'] ?? null;
            if ($inReplyTo && is_string($inReplyTo)) {
                $parent = StatusModel::byUri($inReplyTo);
                if (!$parent && !is_local(parse_url($inReplyTo, PHP_URL_HOST) ?? '')) {
                    $parent = self::fetchRemoteNote($inReplyTo, false, 2);
                }
                if ($parent) {
                    $replyToId  = $parent['id'];
                    $replyToUid = $parent['user_id'];
                } else {
                    $replyToId = $inReplyTo;
                }
            }

            // Record previous version in edit history
            DB::insertIgnore('status_edits', [
                'id'         => uuid(),
                'status_id'  => $existing['id'],
                'content'    => $existing['content'],
                'cw'         => $existing['cw'],
                'sensitive'  => (int)$existing['sensitive'],
                'created_at' => $existing['updated_at'] ?: $existing['created_at'],
            ]);

            DB::update('statuses', [
                'content'    => $newContent !== '' ? $newContent : $existing['content'],
                'title'      => self::apExtractTitle($obj) ?: (string)($existing['title'] ?? ''),
                'cw'         => self::apExtractContentWarning($obj, (string)($existing['cw'] ?? '')),
                'visibility' => self::apVisibility($obj['to'] ?? [], $obj['cc'] ?? []),
                'language'   => is_array($obj['contentMap'] ?? null)
                                    ? (array_key_first((array)$obj['contentMap']) ?? ($existing['language'] ?? 'en'))
                                    : self::apStr($obj['language'] ?? ($existing['language'] ?? 'en'), $existing['language'] ?? 'en'),
                'sensitive'  => (int)($obj['sensitive'] ?? $existing['sensitive']),
                'reply_to_id' => $replyToId,
                'reply_to_uid' => $replyToUid,
                'updated_at' => self::apTimestamp($obj['updated'] ?? null, $now),
            ], 'uri=? AND user_id=?', [$uri, $actorId]);

            $quoteId = null;
            $quoteUri = self::quoteReference($obj);
            if ($quoteUri) {
                $quotedStatus = StatusModel::byUri($quoteUri);
                if (!$quotedStatus) {
                    $quotedStatus = self::fetchRemoteNote($quoteUri, true, 0);
                }
                $quoteId = $quotedStatus ? $quotedStatus['id'] : null;
            }
            DB::run('UPDATE statuses SET quote_of_id=? WHERE id=?', [$quoteId, $existing['id']]);

            if (array_key_exists('attachment', $obj)) {
                DB::run(
                    'DELETE FROM media_attachments WHERE status_id IS NULL AND id IN (SELECT media_id FROM status_media WHERE status_id=?)',
                    [$existing['id']]
                );
                DB::delete('status_media', 'status_id=?', [$existing['id']]);
                foreach (self::apList($obj['attachment'] ?? []) as $pos => $att) {
                    if (!is_array($att)) continue;
                    $url  = self::attachmentUrl($att);
                    $mime = self::apStr($att['mediaType'] ?? '');
                    if (!$url) continue;
                    $type = match(true) {
                        str_starts_with($mime, 'video/') => 'video',
                        str_starts_with($mime, 'audio/') => 'audio',
                        str_starts_with($mime, 'image/') => 'image',
                        default => 'unknown',
                    };
                    $mid  = uuid();
                    DB::insertIgnore('media_attachments', [
                        'id'          => $mid,
                        'user_id'     => $existing['user_id'],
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
                        'status_id' => $existing['id'],
                        'media_id'  => $mid,
                        'position'  => $pos,
                    ]);
                }
            }

            if (isset($obj['tag'])) {
                DB::delete('status_hashtags', 'status_id=?', [$existing['id']]);
                foreach (self::apList($obj['tag'] ?? []) as $tag) {
                    if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
                    $tagName = strtolower(ltrim((string)($tag['name'] ?? ''), '#'));
                    if ($tagName === '') continue;
                    DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
                    $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                    if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $existing['id'], 'hashtag_id' => $ht['id']]);
                }
            }

            if (($obj['type'] ?? '') === 'Question') {
                \App\Models\PollModel::syncRemoteQuestion($existing['id'], $obj);
            }

            if ($oldParent && (string)($oldParent['id'] ?? '') !== '') {
                self::reconcileRepliesForParent((string)$oldParent['id'], (string)($oldParent['uri'] ?? ''), (string)$oldParent['user_id']);
            }
            if ($replyToId !== '' && $replyToId !== null) {
                $newParent = StatusModel::byId((string)$replyToId);
                if (!$newParent && str_starts_with((string)$replyToId, 'http')) {
                    $newParent = StatusModel::byUri((string)$replyToId);
                }
                if ($newParent) {
                    self::reconcileRepliesForParent((string)$newParent['id'], (string)($newParent['uri'] ?? ''), (string)$newParent['user_id']);
                }
            }
            self::reconcileRepliesForParent($existing['id'], $uri, (string)$existing['user_id']);
            return true;
        }

        // Pre-compute local mention targets before the early-return guard so that
        // mentions and DMs from non-followers are still stored and notified.
        // Use the authoritative 'tag' array (ActivityPub standard) as primary source,
        // with content-text parsing as fallback for servers that omit tags.
        $localMentionTargets = [];
        $seenMentionIds = [];
        $addLocalMentionTarget = static function (string $username) use (&$localMentionTargets, &$seenMentionIds): void {
            if ($username === '') return;
            $target = UserModel::byUsername($username);
            if ($target && !in_array($target['id'], $seenMentionIds, true)) {
                $localMentionTargets[] = $target;
                $seenMentionIds[] = $target['id'];
            }
        };
        foreach (self::apList($obj['tag'] ?? []) as $tag) {
            if (!is_array($tag) || ($tag['type'] ?? '') !== 'Mention') continue;
            $href = $tag['href'] ?? '';
            if (!$href || !is_local(parse_url($href, PHP_URL_HOST) ?? '')) continue;
            // Extract username from the href URL (e.g. /users/domingo or /@domingo)
            $path  = parse_url($href, PHP_URL_PATH) ?? '';
            $parts = array_filter(explode('/', trim($path, '/')));
            $uname = ltrim((string)end($parts), '@');
            if (!$uname) continue;
            $addLocalMentionTarget($uname);
        }
        // Fallback: parse content text for mentions not present in tag array
        if (empty($localMentionTargets)) {
            $content = (string)($obj['content'] ?? '');
            $hasHtml = $content !== strip_tags($content);

            if ($hasHtml && preg_match_all('/<a\s[^>]*href=["\']([^"\']+)["\'][^>]*class=["\'][^"\']*mention[^"\']*["\'][^>]*>|<a\s[^>]*class=["\'][^"\']*mention[^"\']*["\'][^>]*href=["\']([^"\']+)["\'][^>]*>/i', $content, $links, PREG_SET_ORDER)) {
                foreach ($links as $link) {
                    $href = trim((string)($link[1] ?: $link[2]));
                    if ($href === '' || !is_local(parse_url($href, PHP_URL_HOST) ?? '')) continue;
                    $path = (string)(parse_url($href, PHP_URL_PATH) ?? '');
                    $parts = array_filter(explode('/', trim($path, '/')));
                    $uname = ltrim((string)end($parts), '@');
                    $addLocalMentionTarget($uname);
                }
            }

            foreach (extract_mentions(strip_tags($content)) as $m) {
                if (!is_local($m['domain'])) continue;
                if ($hasHtml && empty($m['remote'])) continue;
                $addLocalMentionTarget($m['username']);
            }
        }

        // Store the post if: a local user follows this actor, OR the post mentions a local user
        $hasFollower = (bool)DB::one(
            "SELECT 1 FROM follows f
             WHERE f.following_id=? AND f.pending=0
             AND f.follower_id IN (SELECT id FROM users WHERE is_suspended=0)
             LIMIT 1",
            [$actorId]
        );
        if (!$hasFollower && empty($localMentionTargets)) return true;

        $now = now_iso();
        $id  = flake_id();

        // Resolver reply_to_id e reply_to_uid
        $replyToId  = null;
        $replyToUid = null;
        $inReplyTo  = $obj['inReplyTo'] ?? null;
        if ($inReplyTo && is_string($inReplyTo)) {
            $parent = StatusModel::byUri($inReplyTo);
            if (!$parent && !is_local(parse_url($inReplyTo, PHP_URL_HOST) ?? '')) {
                // Parent post not cached — fetch it so context thread is visible.
                // Limit ancestor chain to 2 levels to cap synchronous HTTP calls during
                // inbox processing (each level = 1 outgoing HTTP request, blocks response).
                $parent = self::fetchRemoteNote($inReplyTo, false, 2);
            }
            if ($parent) {
                $replyToId  = $parent['id'];
                $replyToUid = $parent['user_id'];
            } else {
                // Fallback: store the URI so the link is not completely lost
                $replyToId = $inReplyTo;
            }
        }

        // Replies to a local post should notify the local author even if the remote
        // server omitted an explicit Mention tag for them.
        if ($replyToUid && !in_array($replyToUid, $seenMentionIds, true)) {
            $replyTarget = UserModel::byId($replyToUid);
            if ($replyTarget && (string)($replyTarget['id'] ?? '') !== $actorId) {
                $localMentionTargets[] = $replyTarget;
                $seenMentionIds[] = $replyTarget['id'];
            }
        }

        // Resolve quote_of_id from quoteUri (FEP-e232 / fedibird / Misskey extension)
        $quoteOfId = null;
        $quoteUri = self::quoteReference($obj);
        if ($quoteUri) {
            $quotedStatus = StatusModel::byUri($quoteUri);
            if (!$quotedStatus) {
                // Quoted post not cached locally — try to fetch it from the remote server
                $quotedStatus = self::fetchRemoteNote($quoteUri, true, 0);
            }
            $quoteOfId = $quotedStatus ? $quotedStatus['id'] : null;
        }

        DB::insertIgnore('statuses', [
            'id'          => $id,
            'uri'         => $uri,
            'user_id'     => $actorId,
            'reply_to_id' => $replyToId,
            'reply_to_uid'=> $replyToUid,
            'reblog_of_id'=> null,
            'quote_of_id' => $quoteOfId,
            'title'       => self::apExtractTitle($obj),
            'content'     => self::apExtractContent($obj),
            'cw'          => self::apExtractContentWarning($obj),
            'visibility'  => self::apVisibility($obj['to'] ?? [], $obj['cc'] ?? []),
            'language'    => is_array($obj['contentMap'] ?? null)
                                ? (array_key_first((array)$obj['contentMap']) ?? 'en')
                                : self::apStr($obj['language'] ?? 'en', 'en'),
            'sensitive'   => (int)($obj['sensitive'] ?? false),
            'local'       => 0,
            'reply_count' => 0,
            'reblog_count'=> 0,
            'favourite_count' => 0,
            'created_at'  => self::apTimestamp($obj['published'] ?? null, $now),
            'updated_at'  => self::apTimestamp($obj['updated'] ?? null, self::apTimestamp($obj['published'] ?? null, $now)),
        ]);

        // Guardar attachments (imagens, vídeos)
        foreach (self::apList($obj['attachment'] ?? []) as $pos => $att) {
            if (!is_array($att)) continue;
            $url  = self::attachmentUrl($att);
            $mime = self::apStr($att['mediaType'] ?? '');
            if (!$url) continue;
            $type = match(true) {
                str_starts_with($mime, 'video/') => 'video',
                str_starts_with($mime, 'audio/') => 'audio',
                str_starts_with($mime, 'image/') => 'image',
                default => 'unknown',
            };
            $mid  = uuid();
            DB::insertIgnore('media_attachments', [
                'id'          => $mid,
                'user_id'     => $actorId,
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
                'status_id' => $id,
                'media_id'  => $mid,
                'position'  => $pos,
            ]);
        }

        // Incrementar reply_count no post pai se existir localmente
        if ($replyToId && !str_starts_with((string)$replyToId, 'http')) {
            DB::run('UPDATE statuses SET reply_count=reply_count+1 WHERE id=?', [$replyToId]);
        }

        self::reconcileRepliesForParent($id, $uri, $actorId);

        if (($obj['type'] ?? '') === 'Question') {
            \App\Models\PollModel::syncRemoteQuestion($id, $obj);
        }

        // Index hashtags from remote posts so tag timelines and hashtag follows work
        foreach (self::apList($obj['tag'] ?? []) as $tag) {
            if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
            $tagName = strtolower(ltrim($tag['name'] ?? '', '#'));
            if (!$tagName) continue;
            DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
            $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
            if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $id, 'hashtag_id' => $ht['id']]);
        }

        // Pre-fetch mentioned actors from the tag array so buildMentions() can resolve them
        foreach (self::apList($obj['tag'] ?? []) as $tag) {
            if (!is_array($tag) || ($tag['type'] ?? '') !== 'Mention') continue;
            $href = $tag['href'] ?? '';
            if ($href && !is_local(parse_url($href, PHP_URL_HOST) ?? '')) {
                RemoteActorModel::fetch($href);
            }
        }

        // Mention notifications for local users (using pre-computed list)
        foreach ($localMentionTargets as $target) {
            self::insertRemoteNotification($target['id'], $actorId, 'mention', $id, $now);
        }

        // 'status' notifications: alert local users who follow this actor with notify=true
        $notifyFollowers = DB::all(
            'SELECT follower_id FROM follows WHERE following_id=? AND pending=0 AND notify=1
             AND follower_id IN (SELECT id FROM users WHERE is_suspended=0)',
            [$actorId]
        );
        foreach ($notifyFollowers as $row) {
            // Don't duplicate a mention notification the user already received
            $alreadyMentioned = DB::one(
                'SELECT 1 FROM notifications WHERE user_id=? AND status_id=? AND type=?',
                [$row['follower_id'], $id, 'mention']
            );
            if ($alreadyMentioned) continue;
            self::insertRemoteNotification($row['follower_id'], $actorId, 'status', $id, $now);
        }

        // Proactively fetch link card for remote posts so it appears in timelines.
        // Deferred so cURL latency doesn't delay the inbox HTTP response.
        $cardContent = $obj['content'] ?? '';
        if ($cardContent) {
            defer_after_response(function () use ($cardContent) {
                try {
                    \App\Controllers\Api\StatusesCtrl::fetchCard(['content' => $cardContent, 'local' => 0], true);
                } catch (\Throwable) {}
            });
        }

        return true;
    }

    private static function onPollVoteCreate(array $obj, string $actorId): bool
    {
        $replyTo = is_string($obj['inReplyTo'] ?? null) ? $obj['inReplyTo'] : '';
        if ($replyTo === '') return false;

        $status = StatusModel::byUri($replyTo);
        if (!$status || (int)($status['local'] ?? 0) !== 1) return false;

        $poll = PollModel::byStatusId($status['id']);
        if (!$poll) return false;
        if (!empty($poll['closed_at'])) return true;
        if (DB::one('SELECT 1 FROM poll_votes WHERE poll_id=? AND user_id=?', [$poll['id'], $actorId])) return true;

        $titles = [];
        $name = trim((string)($obj['name'] ?? ''));
        if ($name !== '') $titles[] = $name;
        $content = trim(strip_tags((string)($obj['content'] ?? '')));
        if ($content !== '' && $content !== $name) $titles[] = $content;
        $choices = PollModel::choicePositionsByTitles($poll, $titles);
        if (!$choices) return true;

        $votedPoll = PollModel::tryVote($poll, $actorId, array_map('strval', $choices), true);
        if (!$votedPoll) return true;

        $owner = UserModel::byId($status['user_id']);
        if ($owner) {
            $update = Builder::update($status, $owner);
            Delivery::queueToFollowers($owner, $update);
        }

        return true;
    }

    /**
     * Return a note only if its origin vouches for it.
     *
     * A copy of a note is trusted as-is only when it came from the server the
     * note lives on ($source is the URL that server served it from). Anything
     * else (a copy inside someone else's Announce, an item in another server's
     * collection, a document whose id points elsewhere) is re-fetched from the
     * note's own id. The note's author must live on the same host as the note.
     */
    private static function noteDataFromOrigin(?array $data, string $uri, string $source): ?array
    {
        $accept = 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams", application/ld+json';
        $id = is_array($data) && is_string($data['id'] ?? null) ? trim($data['id']) : '';
        if (!is_array($data) || $id === '' || $source === '' || !self::urlHostMatches($id, $source)) {
            $target = $id !== '' ? $id : $uri;
            if ($target === '' || is_local(parse_url($target, PHP_URL_HOST) ?? '')) return null;
            $data = RemoteActorModel::httpGet($target, $accept);
            $id = is_array($data) && is_string($data['id'] ?? null) ? trim($data['id']) : '';
            if ($id === '' || !self::urlHostMatches($id, $target)) return null;
        }
        $authors = self::objectAttributedActorIds($data);
        if ($authors === []) return null;
        foreach ($authors as $author) {
            if (!self::urlHostMatches($author, $id)) return null;
        }
        return $data;
    }

    /**
     * Fetch a remote Note by URI and insert it into the local statuses table.
     * Used when a received post quotes or replies to a remote post we don't have cached.
     *
     * @param bool $resolveNested   When true (default), resolves quoteUri one level deep.
     *                              Pass false when called recursively to prevent infinite loops.
     * @param int  $ancestorDepth   How many more levels of inReplyTo to follow up the thread.
     *                              Default 4 means we resolve up to 4 ancestors from the entry point.
     */
    public static function fetchRemoteNote(string $uri, bool $resolveNested = true, int $ancestorDepth = 4, bool $refreshExisting = false): ?array
    {
        if (is_local(parse_url($uri, PHP_URL_HOST) ?? '')) return null;

        $data = RemoteActorModel::httpGet(
            $uri,
            'application/activity+json'
        );
        return self::storeFetchedRemoteNoteData($data, $uri, $resolveNested, $ancestorDepth, $refreshExisting, $uri);
    }

    /**
     * @param string $source URL of the server that provided $data (the fetched URL,
     *                       or the collection it was embedded in).
     */
    private static function storeFetchedRemoteNoteData(?array $data, string $uri, bool $resolveNested = true, int $ancestorDepth = 4, bool $refreshExisting = false, string $source = ''): ?array
    {
        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        if (!$data || !in_array($data['type'] ?? '', $noteTypes, true)) return null;
        $data = self::noteDataFromOrigin($data, $uri, $source);
        if (!$data || !in_array($data['type'] ?? '', $noteTypes, true)) return null;

        $noteUri = $data['id'] ?? $uri;

        // May have been inserted by a concurrent request
        $existing = StatusModel::byUri($noteUri);
        if ($existing) {
            if (!$refreshExisting) return $existing;
            $attributedActorIds = self::objectAttributedActorIds($data);
            if ($attributedActorIds !== []) {
                $ownsExisting = false;
                foreach ($attributedActorIds as $attributedActorId) {
                    if (self::sameActorIdentity($attributedActorId, (string)($existing['user_id'] ?? ''))) {
                        $ownsExisting = true;
                        break;
                    }
                }
                if (!$ownsExisting) return $existing;
            }

            $now = now_iso();
            $oldParent = null;
            $oldReplyToId = (string)($existing['reply_to_id'] ?? '');
            if ($oldReplyToId !== '') {
                $oldParent = StatusModel::byId($oldReplyToId);
                if (!$oldParent && str_starts_with($oldReplyToId, 'http')) {
                    $oldParent = StatusModel::byUri($oldReplyToId);
                }
            }

            $replyToId  = null;
            $replyToUid = null;
            $inReplyTo  = $data['inReplyTo'] ?? null;
            if ($inReplyTo && is_string($inReplyTo)) {
                $parent = StatusModel::byUri($inReplyTo);
                if (!$parent && $ancestorDepth > 0 && !is_local(parse_url($inReplyTo, PHP_URL_HOST) ?? '')) {
                    $parent = self::fetchRemoteNote($inReplyTo, false, $ancestorDepth - 1);
                }
                if ($parent) {
                    $replyToId  = $parent['id'];
                    $replyToUid = $parent['user_id'];
                } else {
                    $replyToId = $inReplyTo;
                }
            }

            DB::update('statuses', [
                'content'    => self::apExtractContent($data) ?: $existing['content'],
                'title'      => self::apExtractTitle($data) ?: (string)($existing['title'] ?? ''),
                'cw'         => self::apExtractContentWarning($data, (string)($existing['cw'] ?? '')),
                'visibility' => self::apVisibility($data['to'] ?? [], $data['cc'] ?? []),
                'language'   => is_array($data['contentMap'] ?? null)
                                    ? (array_key_first((array)$data['contentMap']) ?? ($existing['language'] ?? 'en'))
                                    : self::apStr($data['language'] ?? ($existing['language'] ?? 'en'), $existing['language'] ?? 'en'),
                'sensitive'  => (int)($data['sensitive'] ?? $existing['sensitive']),
                'reply_to_id' => $replyToId,
                'reply_to_uid' => $replyToUid,
                'updated_at' => self::apTimestamp($data['updated'] ?? null, $now),
            ], 'id=?', [$existing['id']]);

            $quoteId = null;
            $qUri = self::quoteReference($data);
            if ($qUri && $qUri !== $noteUri) {
                $qStatus = StatusModel::byUri($qUri)
                    ?? self::fetchRemoteNote($qUri, false, 0);
                $quoteId = $qStatus['id'] ?? null;
            }
            DB::run('UPDATE statuses SET quote_of_id=? WHERE id=?', [$quoteId, $existing['id']]);

            DB::run(
                'DELETE FROM media_attachments WHERE status_id IS NULL AND id IN (SELECT media_id FROM status_media WHERE status_id=?)',
                [$existing['id']]
            );
            DB::delete('status_media', 'status_id=?', [$existing['id']]);
            foreach (self::apList($data['attachment'] ?? []) as $pos => $att) {
                if (!is_array($att)) continue;
                $url = self::attachmentUrl($att);
                if (!$url) continue;
                $mime = self::apStr($att['mediaType'] ?? '');
                $type = match(true) {
                    str_starts_with($mime, 'video/') => 'video',
                    str_starts_with($mime, 'audio/') => 'audio',
                    str_starts_with($mime, 'image/') => 'image',
                    default => 'unknown',
                };
                $mid  = uuid();
                DB::insertIgnore('media_attachments', [
                    'id'          => $mid,
                    'user_id'     => $existing['user_id'],
                    'status_id'   => null,
                    'type'        => $type,
                    'url'         => $url,
                    'preview_url' => self::attachmentPreviewUrl($att, $data['preview'] ?? null) ?: $url,
                    'description' => self::attachmentDescription($att, $data['preview'] ?? null),
                    'blurhash'    => self::apStr($att['blurhash'] ?? ''),
                    'width'       => self::attachmentDimension($att, $data['preview'] ?? null, 'width'),
                    'height'      => self::attachmentDimension($att, $data['preview'] ?? null, 'height'),
                    'created_at'  => $now,
                ]);
                DB::insertIgnore('status_media', ['status_id' => $existing['id'], 'media_id' => $mid, 'position' => $pos]);
            }

            DB::delete('status_hashtags', 'status_id=?', [$existing['id']]);
            foreach (self::apList($data['tag'] ?? []) as $tag) {
                if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
                $tagName = strtolower(ltrim((string)($tag['name'] ?? ''), '#'));
                if ($tagName === '') continue;
                $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                if (!$ht) {
                    DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
                    $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                }
                if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $existing['id'], 'hashtag_id' => $ht['id']]);
            }

            if (($data['type'] ?? '') === 'Question') {
                \App\Models\PollModel::syncRemoteQuestion($existing['id'], $data);
            }

            if ($oldParent && (string)($oldParent['id'] ?? '') !== '') {
                self::reconcileRepliesForParent((string)$oldParent['id'], (string)($oldParent['uri'] ?? ''), (string)$oldParent['user_id']);
            }
            if ($replyToId !== '' && $replyToId !== null) {
                $newParent = StatusModel::byId((string)$replyToId);
                if (!$newParent && str_starts_with((string)$replyToId, 'http')) {
                    $newParent = StatusModel::byUri((string)$replyToId);
                }
                if ($newParent) {
                    self::reconcileRepliesForParent((string)$newParent['id'], (string)($newParent['uri'] ?? ''), (string)$newParent['user_id']);
                }
            }
            self::reconcileRepliesForParent($existing['id'], $noteUri, (string)$existing['user_id']);

            return StatusModel::byUri($noteUri);
        }

        $actorId = is_string($data['attributedTo'] ?? null) ? $data['attributedTo'] : '';
        if ($actorId) RemoteActorModel::fetch($actorId);

        $now = now_iso();
        $sid = flake_id();

        // Resolve ancestor (inReplyTo) before inserting so reply_to_id is set correctly.
        // Fetch up the chain recursively (depth-limited) so the full thread context is visible.
        $replyToId  = null;
        $replyToUid = null;
        $inReplyTo  = $data['inReplyTo'] ?? null;
        if ($inReplyTo && is_string($inReplyTo) && $ancestorDepth > 0) {
            $parent = StatusModel::byUri($inReplyTo);
            if (!$parent && !is_local(parse_url($inReplyTo, PHP_URL_HOST) ?? '')) {
                $parent = self::fetchRemoteNote($inReplyTo, false, $ancestorDepth - 1);
            }
            if ($parent) {
                $replyToId  = $parent['id'];
                $replyToUid = $parent['user_id'];
            } else {
                $replyToId = $inReplyTo; // store URI as fallback so the link isn't lost
            }
        }

        DB::insertIgnore('statuses', [
            'id'              => $sid,
            'uri'             => $noteUri,
            'user_id'         => $actorId ?: $noteUri,
            'reply_to_id'     => $replyToId,
            'reply_to_uid'    => $replyToUid,
            'reblog_of_id'    => null,
            'quote_of_id'     => null,
            'title'           => self::apExtractTitle($data),
            'content'         => self::apExtractContent($data),
            'cw'              => self::apExtractContentWarning($data),
            'visibility'      => self::apVisibility($data['to'] ?? [], $data['cc'] ?? []),
            'language'        => is_array($data['contentMap'] ?? null)
                                    ? (array_key_first((array)$data['contentMap']) ?? 'en')
                                    : self::apStr($data['language'] ?? 'en', 'en'),
            'sensitive'       => (int)($data['sensitive'] ?? false),
            'local'           => 0,
            'reply_count'     => 0,
            'reblog_count'    => 0,
            'favourite_count' => 0,
            'created_at'      => self::apTimestamp($data['published'] ?? null, $now),
            'updated_at'      => self::apTimestamp($data['updated'] ?? null, self::apTimestamp($data['published'] ?? null, $now)),
        ]);

        // Store media attachments of the fetched note (images, videos)
        foreach (self::apList($data['attachment'] ?? []) as $pos => $att) {
            if (!is_array($att)) continue;
            $url = self::attachmentUrl($att);
            if (!$url) continue;
            $mime = self::apStr($att['mediaType'] ?? '');
            $type = match(true) {
                str_starts_with($mime, 'video/') => 'video',
                str_starts_with($mime, 'audio/') => 'audio',
                str_starts_with($mime, 'image/') => 'image',
                default => 'unknown',
            };
            $mid  = uuid();
            DB::insertIgnore('media_attachments', [
                'id'          => $mid,
                'user_id'     => $actorId ?: $noteUri,
                'status_id'   => null,
                'type'        => $type,
                'url'         => $url,
                'preview_url' => self::attachmentPreviewUrl($att, $data['preview'] ?? null) ?: $url,
                'description' => self::attachmentDescription($att, $data['preview'] ?? null),
                'blurhash'    => self::apStr($att['blurhash'] ?? ''),
                'width'       => self::attachmentDimension($att, $data['preview'] ?? null, 'width'),
                'height'      => self::attachmentDimension($att, $data['preview'] ?? null, 'height'),
                'created_at'  => $now,
            ]);
            DB::insertIgnore('status_media', ['status_id' => $sid, 'media_id' => $mid, 'position' => $pos]);
        }

        // Resolve quoteUri of the fetched note so quoted content is visible in clients.
        // $resolveNested=false prevents infinite recursion (we only go 1 level deep).
        if ($resolveNested) {
            $qUri = self::quoteReference($data);
            if ($qUri && $qUri !== $noteUri) {
                $qStatus = StatusModel::byUri($qUri)
                    ?? self::fetchRemoteNote($qUri, false, 0);
                if ($qStatus) {
                    DB::run(
                        'UPDATE statuses SET quote_of_id=? WHERE id=? AND quote_of_id IS NULL',
                        [$qStatus['id'], $sid]
                    );
                }
            }
        }

        if (($data['type'] ?? '') === 'Question') {
            \App\Models\PollModel::syncRemoteQuestion($sid, $data);
        }

        foreach (self::apList($data['tag'] ?? []) as $tag) {
            if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
            $tagName = strtolower(ltrim($tag['name'] ?? '', '#'));
            if (!$tagName) continue;
            DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
            $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
            if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $sid, 'hashtag_id' => $ht['id']]);
        }

        self::reconcileRepliesForParent($sid, $noteUri, $actorId ?: $noteUri);

        return StatusModel::byUri($noteUri);
    }

    /**
     * Best-effort remote thread enrichment for context() of a cached remote post.
     * Fetches a small portion of the remote replies collection, when exposed,
     * and caches discovered replies locally.
     */
    public static function opportunisticFetchRepliesForContext(array $status, int $objectBudget = 20, int $fetchBudget = 3, ?array $prefetchedNote = null): int
    {
        if ((int)($status['local'] ?? 0) === 1) return 0;
        $statusUri = (string)($status['uri'] ?? '');
        if ($statusUri === '' || is_local(parse_url($statusUri, PHP_URL_HOST) ?? '')) return 0;

        $note = $prefetchedNote ?? RemoteActorModel::httpGet($statusUri, 'application/activity+json');
        if (!is_array($note)) return 0;

        $resources = [];
        $seenResources = [];
        $seenObjects = [];
        $imported = 0;
        $remainingObjects = max(0, $objectBudget);
        $remainingFetches = max(0, $fetchBudget);

        self::queueRepliesCollectionResource($resources, $seenResources, $note['replies'] ?? null);

        while ($resources && $remainingObjects > 0 && $remainingFetches >= 0) {
            $resource = array_shift($resources);
            $payload = null;
            // Inline items are only trusted as copies from the server that served them.
            $payloadSource = is_string($resource) ? $resource : $statusUri;
            if (is_string($resource)) {
                if ($remainingFetches <= 0) break;
                $remainingFetches--;
                $payload = RemoteActorModel::httpGet($resource, 'application/activity+json');
            } elseif (is_array($resource)) {
                $payload = $resource;
            }
            if (!is_array($payload)) continue;

            foreach (self::extractRepliesCollectionItems($payload) as $item) {
                if ($remainingObjects <= 0) break 2;

                $itemId = null;
                if (is_string($item)) {
                    $itemId = $item;
                } elseif (is_array($item) && is_string($item['id'] ?? null)) {
                    $itemId = $item['id'];
                }
                if (!$itemId || isset($seenObjects[$itemId]) || $itemId === $statusUri) continue;
                $seenObjects[$itemId] = true;

                $before = StatusModel::byUri($itemId);
                $cached = is_array($item)
                    ? self::storeFetchedRemoteNoteData($item, $itemId, false, 1, true, $payloadSource)
                    : self::fetchRemoteNote($itemId, false, 1, true);
                if ($cached) {
                    $remainingObjects--;
                    if (!$before) $imported++;
                }
            }

            if ($remainingObjects <= 0) break;
            if ($remainingFetches > 0) {
                self::queueRepliesCollectionResource($resources, $seenResources, $payload['first'] ?? null);
                self::queueRepliesCollectionResource($resources, $seenResources, $payload['next'] ?? null);
            }
        }

        return $imported;
    }

    private static function queueRepliesCollectionResource(array &$queue, array &$seen, mixed $resource): void
    {
        if (is_string($resource)) {
            if ($resource === '' || isset($seen[$resource])) return;
            $seen[$resource] = true;
            $queue[] = $resource;
            return;
        }
        if (!is_array($resource)) return;
        $key = '';
        if (is_string($resource['id'] ?? null)) {
            $key = $resource['id'];
        } elseif (isset($resource['first']) || isset($resource['next']) || isset($resource['items']) || isset($resource['orderedItems'])) {
            $key = md5(json_encode($resource));
        }
        if ($key !== '' && isset($seen[$key])) return;
        if ($key !== '') $seen[$key] = true;
        $queue[] = $resource;
    }

    private static function extractRepliesCollectionItems(array $payload): array
    {
        foreach (['orderedItems', 'items'] as $key) {
            if (!isset($payload[$key])) continue;
            $items = self::apList($payload[$key]);
            if ($items) return $items;
        }
        $first = $payload['first'] ?? null;
        if (is_array($first)) {
            foreach (['orderedItems', 'items'] as $key) {
                if (!isset($first[$key])) continue;
                $items = self::apList($first[$key]);
                if ($items) return $items;
            }
        }
        return [];
    }

    private static function onUpdate(array $a, string $actorId): bool
    {
        $obj = $a['object'] ?? null;
        if (!is_array($obj)) return true;

        $type = $obj['type'] ?? '';

        // Actor update
        if (in_array($type, ['Person', 'Service', 'Application', 'Group', 'Organization'])) {
            RemoteActorModel::fetch($actorId, true);
            return true;
        }

        // Note/Article update (edit)
        if (in_array($type, ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'], true)) {
            $uri = $obj['id'] ?? '';
            if (!$uri) return false;
            $existing = StatusModel::byUri($uri);
            if (!$existing) return true; // not cached locally, ignore
            if ((int)($existing['local'] ?? 0) === 1) return true;
            if (!self::sameActorIdentity((string)($existing['user_id'] ?? ''), $actorId)) {
                self::log($actorId, 'Update-rejected', $a, 'actor does not own cached status');
                return false;
            }
            if (!self::objectAttributedToMatchesActor($obj, $actorId)) {
                self::log($actorId, 'Update-rejected', $a, 'object attributedTo does not match actor');
                return false;
            }

            $now = now_iso();
            $newContent = self::apExtractContent($obj);

            // Record previous version in edit history before overwriting
            DB::insertIgnore('status_edits', [
                'id'         => uuid(),
                'status_id'  => $existing['id'],
                'content'    => $existing['content'],
                'cw'         => $existing['cw'],
                'sensitive'  => (int)$existing['sensitive'],
                'created_at' => $existing['updated_at'] ?: $existing['created_at'],
            ]);

            DB::update('statuses', [
                'content'    => $newContent !== '' ? $newContent : $existing['content'],
                'title'      => self::apExtractTitle($obj) ?: (string)($existing['title'] ?? ''),
                'cw'         => self::apExtractContentWarning($obj, (string)($existing['cw'] ?? '')),
                'language'   => is_array($obj['contentMap'] ?? null)
                                    ? (array_key_first((array)$obj['contentMap']) ?? ($existing['language'] ?? 'en'))
                                    : self::apStr($obj['language'] ?? ($existing['language'] ?? 'en'), $existing['language'] ?? 'en'),
                'sensitive'  => (int)($obj['sensitive'] ?? $existing['sensitive']),
                'updated_at' => self::apTimestamp($obj['updated'] ?? null, $now),
            ], 'uri=? AND user_id=?', [$uri, $actorId]);

            if (($obj['type'] ?? '') === 'Question') {
                \App\Models\PollModel::syncRemoteQuestion($existing['id'], $obj);
            }

            if (array_key_exists('quote', $obj) || array_key_exists('quoteUri', $obj) || array_key_exists('quoteUrl', $obj) || array_key_exists('_misskey_quote', $obj)) {
                $qUri = self::quoteReference($obj);
                $quoteId = null;
                if ($qUri) {
                    $quotedStatus = StatusModel::byUri($qUri)
                        ?? self::fetchRemoteNote($qUri, true, 0);
                    $quoteId = $quotedStatus['id'] ?? null;
                }
                DB::run('UPDATE statuses SET quote_of_id=? WHERE id=?', [$quoteId, $existing['id']]);
            }

            if (array_key_exists('attachment', $obj)) {
                DB::run(
                    'DELETE FROM media_attachments WHERE status_id IS NULL AND id IN (SELECT media_id FROM status_media WHERE status_id=?)',
                    [$existing['id']]
                );
                DB::delete('status_media', 'status_id=?', [$existing['id']]);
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
                        'user_id'     => $existing['user_id'],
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
                    DB::insertIgnore('status_media', ['status_id' => $existing['id'], 'media_id' => $mid, 'position' => $pos]);
                }
            }

            // Re-index hashtags if tag array is present in the Update
            if (isset($obj['tag'])) {
                DB::delete('status_hashtags', 'status_id=?', [$existing['id']]);
                foreach (self::apList($obj['tag'] ?? []) as $tag) {
                    if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
                    $tagName = strtolower(ltrim($tag['name'] ?? '', '#'));
                    if (!$tagName) continue;
                    $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                    if (!$ht) {
                        DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now]);
                        $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                    }
                    if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $existing['id'], 'hashtag_id' => $ht['id']]);
                }
            }
        }

        return true;
    }

    private static function onDelete(array $a, string $actorId): bool
    {
        $obj = $a['object'] ?? '';
        $uri = is_string($obj) ? $obj : ($obj['id'] ?? '');
        if (!$uri) return false;

        // Can only delete content attributed to the actor
        $s = StatusModel::byUri($uri);
        if ($s && self::sameActorIdentity((string)($s['user_id'] ?? ''), $actorId)) {
            StatusModel::deleteRemote($s['id']); // handles cascade (reblogs, pins, etc)
        }

        // Actor self-delete (tombstone)
        if (self::sameActorIdentity($uri, $actorId)) {
            $theirStatuses = DB::all('SELECT id FROM statuses WHERE user_id=?', [$actorId]);
            foreach ($theirStatuses as $row) {
                StatusModel::deleteRemote($row['id']);
            }
            // Decrement following_count for local users who followed the deleted actor
            $localFollowers = DB::all(
                'SELECT follower_id FROM follows WHERE following_id=? AND pending=0
                 AND follower_id IN (SELECT id FROM users)',
                [$actorId]
            );
            foreach ($localFollowers as $row) {
                DB::run('UPDATE users SET following_count=MAX(0,following_count-1) WHERE id=?', [$row['follower_id']]);
            }
            $localTargets = DB::all(
                'SELECT following_id FROM follows WHERE follower_id=? AND pending=0
                 AND following_id IN (SELECT id FROM users)',
                [$actorId]
            );
            foreach ($localTargets as $row) {
                DB::run('UPDATE users SET follower_count=MAX(0,follower_count-1) WHERE id=?', [$row['following_id']]);
            }
            DB::delete('remote_actors', 'id=?', [$actorId]);
            DB::delete('follows', 'follower_id=? OR following_id=?', [$actorId, $actorId]);
            DB::delete('notifications', 'from_acct_id=?', [$actorId]);
        }

        return true;
    }

    private static function onFollow(array $a, string $actorId): bool
    {
        $objectId = is_string($a['object'] ?? null)
            ? $a['object']
            : ($a['object']['id'] ?? '');
        $target = self::resolveLocalUser($objectId);
        if (!$target) return false;

        $now     = now_iso();
        $pending = (int)$target['is_locked'];

        // Check if follow already exists (relay retries / duplicate deliveries)
        $existingFollow = DB::one('SELECT id FROM follows WHERE follower_id=? AND following_id=?', [$actorId, $target['id']]);
        if ($existingFollow) return true;

        DB::insertIgnore('follows', [
            'id'          => uuid(),
            'follower_id' => $actorId,
            'following_id'=> $target['id'],
            'pending'     => $pending,
            'notify'      => 0,
            'local'       => 0,
            'created_at'  => $now,
        ]);

        if (!$pending) {
            DB::run('UPDATE users SET follower_count=follower_count+1 WHERE id=?', [$target['id']]);
        }

        self::insertRemoteNotification($target['id'], $actorId, $pending ? 'follow_request' : 'follow', null, $now);

        // Auto-Accept if not locked
        if (!$pending) {
            $remoteActor = RemoteActorModel::fetch($actorId);
            if ($remoteActor) {
                $accept = Builder::accept($target, $a);
                Delivery::queueToActor($target, $remoteActor, $accept);
            }
        }

        return true;
    }

    private static function onUndo(array $a, string $actorId): bool
    {
        $inner = $a['object'] ?? null;
        if (!is_array($inner)) return false;
        $type = $inner['type'] ?? '';

        if ($type === 'Follow') {
            $targetUrl = is_string($inner['object'] ?? null)
                ? $inner['object']
                : ($inner['object']['id'] ?? '');
            $target = self::resolveLocalUser($targetUrl);
            if (!$target) return false;
            $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$actorId, $target['id']]);
            if ($row) {
                DB::delete('follows', 'follower_id=? AND following_id=?', [$actorId, $target['id']]);
                if (!$row['pending']) {
                    DB::run('UPDATE users SET follower_count=MAX(0,follower_count-1) WHERE id=?', [$target['id']]);
                }
                DB::delete('notifications', 'user_id=? AND from_acct_id=? AND type IN (?, ?)', [$target['id'], $actorId, 'follow', 'follow_request']);
            }
            return true;
        }

        if ($type === 'Like') {
            $uri = is_string($inner['object'] ?? null) ? $inner['object'] : '';
            $s   = StatusModel::byUri($uri);
            if ($s) {
                $wasFavourited = (bool)DB::one('SELECT 1 FROM favourites WHERE user_id=? AND status_id=?', [$actorId, $s['id']]);
                DB::delete('favourites', 'user_id=? AND status_id=?', [$actorId, $s['id']]);
                if ($wasFavourited) {
                    DB::run('UPDATE statuses SET favourite_count=MAX(0,favourite_count-1) WHERE id=?', [$s['id']]);
                    DB::delete('notifications', 'user_id=? AND from_acct_id=? AND status_id=? AND type=?', [$s['user_id'], $actorId, $s['id'], 'favourite']);
                }
            }
            return true;
        }

        if ($type === 'Announce') {
            $uri = is_string($inner['object'] ?? null) ? $inner['object'] : '';
            $s   = StatusModel::byUri($uri);
            if ($s) {
                DB::run('UPDATE statuses SET reblog_count=MAX(0,reblog_count-1) WHERE id=?', [$s['id']]);
                // Delete the boost status row (by Announce URI or by actor+reblog_of_id)
                $boostUri = is_string($inner['id'] ?? null) ? $inner['id'] : '';
                if ($boostUri) {
                    $boost = StatusModel::byUri($boostUri);
                    if ($boost) StatusModel::deleteRemote($boost['id']);
                }
                // Fallback: delete any remaining boost rows for this actor+post
                $boostRows = DB::all('SELECT id FROM statuses WHERE user_id=? AND reblog_of_id=?', [$actorId, $s['id']]);
                foreach ($boostRows as $boostRow) {
                    StatusModel::deleteRemote((string)$boostRow['id']);
                }
                DB::delete('notifications', 'user_id=? AND from_acct_id=? AND status_id=? AND type=?', [$s['user_id'], $actorId, $s['id'], 'reblog']);
            }
            return true;
        }

        return false;
    }

    private static function onQuoteRequest(array $a, string $actorId): bool
    {
        $activityUri = trim((string)($a['id'] ?? ''));
        $quotedUri = self::apObjectId($a['object'] ?? null);
        $quoteUri = self::apObjectId($a['instrument'] ?? null);

        if ($activityUri === '' || $quotedUri === '' || $quoteUri === '' || $actorId === '') {
            return false;
        }

        $quoted = StatusModel::byUri($quotedUri);
        if (!$quoted || (int)($quoted['local'] ?? 0) !== 1) return false;

        $target = UserModel::byId((string)$quoted['user_id']);
        if (!$target) return false;

        $remoteActor = RemoteActorModel::fetch($actorId);
        if (!$remoteActor) return false;

        $accepted = self::quoteRequestCanBeAccepted($a, $actorId, $quoted, $target, $quoteUri);
        $authorization = QuoteAuthorizationModel::upsertDecision(
            (string)$target['id'],
            (string)$quoted['id'],
            (string)$quoted['uri'],
            $actorId,
            $quoteUri,
            $activityUri,
            $accepted ? 'accepted' : 'rejected'
        );

        if ($accepted) {
            $quoteStatus = self::cacheAcceptedQuoteStatus($quoteUri, $quoted);
            if ($quoteStatus) {
                self::insertRemoteNotification((string)$target['id'], $actorId, 'quote', (string)$quoteStatus['id'], now_iso());
            }
            $accept = Builder::acceptQuoteRequest($target, $a, $authorization);
            Delivery::queueToActorInbox($target, $remoteActor, $accept);
        } else {
            $reject = Builder::rejectQuoteRequest($target, $actorId, $a);
            Delivery::queueToActorInbox($target, $remoteActor, $reject);
        }

        return true;
    }

    private static function quoteRequestCanBeAccepted(array $request, string $actorId, array $quoted, array $target, string $quoteUri): bool
    {
        if (!in_array((string)($quoted['visibility'] ?? ''), ['public', 'unlisted'], true)) return false;
        if (!StatusModel::canView($quoted, null)) return false;
        if (!self::quoteRequestInstrumentIsPlausible($request['instrument'] ?? null, $actorId, (string)$quoted['uri'], $quoteUri)) {
            return false;
        }

        if (DB::one('SELECT 1 FROM blocks WHERE user_id=? AND target_id=? LIMIT 1', [$target['id'], $actorId])) {
            return false;
        }

        $actorDomain = strtolower((string)(parse_url($actorId, PHP_URL_HOST) ?? ''));
        if ($actorDomain !== '' && in_array($actorDomain, StatusModel::blockedDomains((string)$target['id']), true)) {
            return false;
        }

        $targetActor = actor_url((string)$target['username']);
        if (self::sameActorIdentity($actorId, $targetActor)) return true;

        $policy = StatusModel::normalizeQuotePolicy($quoted['quote_policy'] ?? null, (string)($quoted['visibility'] ?? 'public'));
        if ($policy === 'public') return true;
        if ($policy === 'followers') {
            return (bool)DB::one(
                'SELECT 1 FROM follows WHERE follower_id=? AND following_id=? AND pending=0 LIMIT 1',
                [$actorId, $target['id']]
            );
        }

        return false;
    }

    private static function quoteRequestInstrumentIsPlausible(mixed $instrument, string $actorId, string $quotedUri, string $quoteUri): bool
    {
        if (!preg_match('#^https?://#i', $quoteUri)) return false;
        if (!self::urlHostMatches($quoteUri, $actorId)) return false;

        if (!is_array($instrument)) return true;

        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        if (!in_array((string)($instrument['type'] ?? ''), $noteTypes, true)) return false;
        if (!self::objectAttributedToMatchesActor($instrument, $actorId)) return false;

        $quotedRef = self::quoteReference($instrument);
        return $quotedRef !== null && self::sameStatusReference($quotedRef, $quotedUri);
    }

    private static function cacheAcceptedQuoteStatus(string $quoteUri, array $quoted): ?array
    {
        $quoteStatus = StatusModel::byUri($quoteUri)
            ?? self::fetchRemoteNote($quoteUri, true, 0);
        if (!$quoteStatus) return null;

        DB::run(
            'UPDATE statuses SET quote_of_id=? WHERE id=?',
            [(string)$quoted['id'], (string)$quoteStatus['id']]
        );
        return StatusModel::byId((string)$quoteStatus['id']) ?? $quoteStatus;
    }

    private static function quoteRequestActivityUriFromObject(mixed $object): string
    {
        if (is_string($object)) return trim($object);
        if (!is_array($object) || (string)($object['type'] ?? '') !== 'QuoteRequest') return '';
        return self::apObjectId($object);
    }

    private static function embeddedQuoteAuthorizationMatches(mixed $result, array $authorization, string $actorId): bool
    {
        if (!is_array($result)) return true;
        $types = is_array($result['type'] ?? null) ? $result['type'] : [($result['type'] ?? 'QuoteAuthorization')];
        $hasQuoteAuthorizationType = false;
        foreach ($types as $type) {
            if (in_array((string)$type, ['QuoteAuthorization', 'https://w3id.org/fep/044f#QuoteAuthorization'], true)) {
                $hasQuoteAuthorizationType = true;
                break;
            }
        }
        if (!$hasQuoteAuthorizationType) return false;

        $attributedTo = self::apObjectId($result['attributedTo'] ?? null);
        if ($attributedTo !== '' && !self::sameActorIdentity($attributedTo, $actorId)) return false;

        $interactingObject = self::apObjectId($result['interactingObject'] ?? null);
        if ($interactingObject !== '' && !self::sameStatusReference($interactingObject, (string)$authorization['quote_uri'])) {
            return false;
        }

        $interactionTarget = self::apObjectId($result['interactionTarget'] ?? null);
        if ($interactionTarget !== '' && !self::sameStatusReference($interactionTarget, (string)$authorization['quoted_uri'])) {
            return false;
        }

        return true;
    }

    private static function queueQuoteAuthorizationUpdate(array $quoteStatus, array $quoteAuthor, array $authorization, string $reason): void
    {
        $update = Builder::updateForReason($quoteStatus, $quoteAuthor, $reason);
        Delivery::queueStatusActivity($quoteAuthor, $quoteStatus, $update, ($quoteStatus['visibility'] ?? 'public') === 'public');

        $remoteActorId = (string)($authorization['remote_actor_id'] ?? '');
        if ($remoteActorId === '' || !str_starts_with($remoteActorId, 'http')) return;
        if (is_local(parse_url($remoteActorId, PHP_URL_HOST) ?? '')) return;

        $remoteActor = DB::one('SELECT * FROM remote_actors WHERE id=? LIMIT 1', [$remoteActorId])
            ?? RemoteActorModel::fetch($remoteActorId);
        if ($remoteActor) {
            Delivery::queueToActor($quoteAuthor, $remoteActor, $update);
        }
    }

    private static function onQuoteRequestAcceptActivity(array $a, string $actorId): ?bool
    {
        $activityUri = self::quoteRequestActivityUriFromObject($a['object'] ?? null);
        if ($activityUri === '') return null;

        $authorization = QuoteAuthorizationModel::byActivityUri($activityUri);
        if (!$authorization) return null;
        if (!self::sameActorIdentity($actorId, (string)$authorization['remote_actor_id'])) return false;

        $resultUri = self::apObjectId($a['result'] ?? null);
        if ($resultUri === ''
            || !self::urlHostMatches($resultUri, $actorId)
            || !self::embeddedQuoteAuthorizationMatches($a['result'] ?? null, $authorization, $actorId)) {
            return false;
        }

        $authorization = QuoteAuthorizationModel::markAccepted((string)$authorization['id'], $resultUri) ?? $authorization;
        $quoteStatus = StatusModel::byUri((string)$authorization['quote_uri']);
        if (!$quoteStatus || (int)($quoteStatus['local'] ?? 0) !== 1) return true;

        $quoteAuthor = UserModel::byId((string)$quoteStatus['user_id']);
        if (!$quoteAuthor) return false;

        self::queueQuoteAuthorizationUpdate(
            $quoteStatus,
            $quoteAuthor,
            $authorization,
            'quote-authorization-' . md5($resultUri)
        );
        return true;
    }

    private static function onQuoteRequestRejectActivity(array $a, string $actorId): ?bool
    {
        $activityUri = self::quoteRequestActivityUriFromObject($a['object'] ?? null);
        if ($activityUri === '') return null;

        $authorization = QuoteAuthorizationModel::byActivityUri($activityUri);
        if (!$authorization) return null;
        if (!self::sameActorIdentity($actorId, (string)$authorization['remote_actor_id'])) return false;

        $authorization = QuoteAuthorizationModel::markRejected((string)$authorization['id']) ?? $authorization;
        $quoteStatus = StatusModel::byUri((string)$authorization['quote_uri']);
        if (!$quoteStatus || (int)($quoteStatus['local'] ?? 0) !== 1) return true;

        if ((string)($quoteStatus['quote_of_id'] ?? '') === (string)$authorization['quoted_status_id']) {
            DB::run('UPDATE statuses SET quote_of_id=NULL WHERE id=?', [$quoteStatus['id']]);
            $quoteStatus = StatusModel::byId((string)$quoteStatus['id']) ?? $quoteStatus;
        }

        $quoteAuthor = UserModel::byId((string)$quoteStatus['user_id']);
        if (!$quoteAuthor) return false;

        self::queueQuoteAuthorizationUpdate(
            $quoteStatus,
            $quoteAuthor,
            $authorization,
            'quote-rejected-' . md5($activityUri)
        );
        return true;
    }

    private static function onFeatureRequest(array $a, string $actorId): bool
    {
        $activityUri = trim((string)($a['id'] ?? ''));
        $targetUrl = is_string($a['object'] ?? null)
            ? trim((string)$a['object'])
            : trim((string)($a['object']['id'] ?? ''));
        $collectionUri = trim((string)($a['instrument'] ?? ''));
        if ($activityUri === '' || $targetUrl === '' || $collectionUri === '' || $actorId === '') {
            return false;
        }

        $target = self::resolveLocalUser($targetUrl);
        if (!$target) return false;

        $remoteActor = RemoteActorModel::fetch($actorId);
        if (!$remoteActor) return false;

        if (!self::isAcceptableFeatureRequestCollection($collectionUri, $actorId)) {
            $reject = Builder::rejectFeatureRequest($target, $actorId, $activityUri);
            Delivery::queueToActor($target, $remoteActor, $reject);
            return true;
        }

        $discoverable = (bool)($target['discoverable'] ?? 1);
        $authorization = CollectionFeatureModel::upsertDecision(
            (string)$target['id'],
            $actorId,
            $collectionUri,
            $activityUri,
            $discoverable ? 'accepted' : 'rejected'
        );

        if ($discoverable) {
            $accept = Builder::acceptFeatureRequest($target, $authorization);
            Delivery::queueToActorInbox($target, $remoteActor, $accept);
        } else {
            $reject = Builder::rejectFeatureRequest($target, $actorId, $activityUri);
            Delivery::queueToActorInbox($target, $remoteActor, $reject);
        }

        return true;
    }

    private static function onAccept(array $a, string $actorId): bool
    {
        $inner = $a['object'] ?? null;

        // Relay Accept: relay confirms our Follow subscription
        if (DB::one("SELECT 1 FROM relay_subscriptions WHERE actor_url=? AND status='pending'", [$actorId])) {
            DB::run("UPDATE relay_subscriptions SET status='accepted' WHERE actor_url=?", [$actorId]);
            return true;
        }

        $quoteAccept = self::onQuoteRequestAcceptActivity($a, $actorId);
        if ($quoteAccept !== null) return $quoteAccept;

        if (is_string($inner)) {
            // Some servers send object as the Follow activity URI string.
            // Match only the exact local follower who originated that Follow.
            $follower = self::resolveLocalFollowerFromFollowId($inner, $actorId);
            if (!$follower) return false;
            $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
            if (!$row || !$row['pending']) return true;
            DB::run('UPDATE follows SET pending=0 WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
            DB::run('UPDATE users SET following_count=following_count+1 WHERE id=?', [$follower['id']]);
            return true;
        }

        if (!is_array($inner) || ($inner['type'] ?? '') !== 'Follow') return false;

        $followerUrl = is_string($inner['actor'] ?? null) ? $inner['actor'] : '';
        $follower    = self::resolveLocalUser($followerUrl);
        if (!$follower) return false;

        // Idempotent: skip if already accepted
        $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
        if (!$row || !$row['pending']) return true; // already accepted or follow doesn't exist

        DB::run('UPDATE follows SET pending=0 WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
        DB::run('UPDATE users SET following_count=following_count+1 WHERE id=?', [$follower['id']]);
        return true;
    }

    private static function onReject(array $a, string $actorId): bool
    {
        $inner = $a['object'] ?? null;

        // Relay Reject: relay refused our Follow subscription — remove it so the admin
        // can see it's rejected and try a different relay.
        if (DB::one("SELECT 1 FROM relay_subscriptions WHERE actor_url=?", [$actorId])) {
            DB::run("DELETE FROM relay_subscriptions WHERE actor_url=?", [$actorId]);
            return true;
        }

        $quoteReject = self::onQuoteRequestRejectActivity($a, $actorId);
        if ($quoteReject !== null) return $quoteReject;

        if (is_string($inner)) {
            // Match only the specific pending Follow referenced by the URI.
            $follower = self::resolveLocalFollowerFromFollowId($inner, $actorId);
            if (!$follower) return false;
            $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
            if (!$row || !(int)$row['pending']) return true;
            DB::delete('follows', 'follower_id=? AND following_id=?', [$follower['id'], $actorId]);
            return true;
        }

        if (!is_array($inner) || ($inner['type'] ?? '') !== 'Follow') return false;

        $followerUrl = is_string($inner['actor'] ?? null) ? $inner['actor'] : '';
        $follower    = self::resolveLocalUser($followerUrl);
        if (!$follower) return false;

        $row = DB::one('SELECT pending FROM follows WHERE follower_id=? AND following_id=?', [$follower['id'], $actorId]);
        if (!$row || !(int)$row['pending']) return true;
        DB::delete('follows', 'follower_id=? AND following_id=?', [$follower['id'], $actorId]);
        return true;
    }

    private static function isAcceptableFeatureRequestCollection(string $collectionUri, string $actorId): bool
    {
        if (!preg_match('#^https?://#i', $collectionUri)) return false;
        $collectionHost = strtolower((string)(parse_url($collectionUri, PHP_URL_HOST) ?? ''));
        $actorHost = strtolower((string)(parse_url($actorId, PHP_URL_HOST) ?? ''));
        if ($collectionHost === '' || $actorHost === '' || $collectionHost !== $actorHost) return false;
        return true;
    }

    /**
     * Resolve a same-instance actor URL to a local user.
     */
    private static function resolveLocalUser(string $actorUrl): ?array
    {
        if (!$actorUrl) return null;

        $parts = parse_url($actorUrl);
        if (!is_array($parts)) return null;

        $urlDomain = strtolower((string)($parts['host'] ?? ''));
        if ($urlDomain === '' || !is_local($urlDomain)) return null;

        $path = (string)($parts['path'] ?? '');

        if (preg_match('~^/users/([^/?#]+)$~', $path, $m)) {
            $u = UserModel::byUsername($m[1]);
            if ($u) return $u;
        }

        if (preg_match('~^/@([^/?#]+)$~', $path, $m)) {
            $u = UserModel::byUsername($m[1]);
            if ($u) return $u;
        }

        $pathParts = array_filter(explode('/', trim($path, '/')));
        $last  = ltrim((string)end($pathParts), '@');
        if ($last) return UserModel::byUsername($last);

        return null;
    }

    /**
     * Resolve a local follower from a Follow activity URI generated by Builder::follow().
     * Format: https://our.domain/users/alice#follow/<md5(targetUrl)>
     */
    private static function resolveLocalFollowerFromFollowId(string $followId, string $targetActorId): ?array
    {
        if (!$followId) return null;
        $parts = parse_url($followId);
        $host  = $parts['host'] ?? '';
        if (!$host || !is_local($host)) return null;

        $fragment = $parts['fragment'] ?? '';
        if ($fragment !== 'follow/' . md5($targetActorId)) return null;

        $path = $parts['path'] ?? '';
        if (preg_match('~^/users/([^/?#]+)$~', $path, $m)) {
            return UserModel::byUsername($m[1]);
        }
        if (preg_match('~^/@([^/?#]+)$~', $path, $m)) {
            return UserModel::byUsername($m[1]);
        }
        return null;
    }

    private static function onLike(array $a, string $actorId): bool
    {
        $uri = is_string($a['object'] ?? null) ? $a['object'] : '';
        $s   = StatusModel::byUri($uri);
        if (!$s) return false;

        // Only notify if the liked post belongs to a local user
        $owner = UserModel::byId($s['user_id']);
        if (!$owner) return true; // remote post, just update count

        $alreadyFavourited = (bool)DB::one('SELECT 1 FROM favourites WHERE user_id=? AND status_id=?', [$actorId, $s['id']]);
        DB::insertIgnore('favourites', [
            'id' => uuid(), 'user_id' => $actorId, 'status_id' => $s['id'], 'created_at' => now_iso()
        ]);
        if (!$alreadyFavourited) {
            DB::run('UPDATE statuses SET favourite_count=favourite_count+1 WHERE id=?', [$s['id']]);
            self::insertRemoteNotification($s['user_id'], $actorId, 'favourite', $s['id']);
            self::refreshRemoteNotification($s['user_id'], $actorId, 'favourite', $s['id']);
        }
        return true;
    }

    private static function onAnnounce(array $a, string $actorId): bool
    {
        // Skip boosts from local actors — already handled by StatusesCtrl::reblog()
        if ($actorId && self::isCurrentInstanceActorUrl($actorId)) {
            return true;
        }

        // O object pode ser uma URI (string) ou um Note/Article inline (array)
        $noteTypes = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
        $inlineNote = (is_array($a['object'] ?? null) && in_array($a['object']['type'] ?? '', $noteTypes, true))
            ? $a['object'] : null;
        $objUri = $inlineNote
            ? ($inlineNote['id'] ?? '')
            : (is_string($a['object'] ?? null) ? $a['object'] : ($a['object']['id'] ?? ''));
        if (!$objUri) return true;

        // Relay Announce: accepted relay is broadcasting a public post from the fediverse
        $relay = DB::one(
            "SELECT daily_limit FROM relay_subscriptions
             WHERE actor_url=? AND status='accepted' AND receive_posts=1",
            [$actorId]
        );
        $isRelay = (bool)$relay;
        $isKnownRelay = (bool)DB::one(
            "SELECT 1 FROM relay_subscriptions
             WHERE actor_url=? AND status='accepted'",
            [$actorId]
        );

        // Relay in send-only mode: keep the subscription for outbound fan-out,
        // but ignore inbound Announce broadcasts from that relay entirely.
        if ($isKnownRelay && !$isRelay) {
            return true;
        }

        if ($isRelay) {
            // Enforce daily ingestion limit to prevent DB bloat on shared hosting.
            // Counts remote posts stored today that came via any relay (not from followed accounts).
            $todayStart = gmdate('Y-m-d') . 'T00:00:00Z';
            $limit      = (int)($relay['daily_limit'] ?? 500);
            $storedToday = (int)(DB::one(
                "SELECT COUNT(*) c FROM statuses
                 WHERE local=0 AND created_at>=?
                   AND user_id NOT IN (SELECT following_id FROM follows WHERE pending=0)",
                [$todayStart]
            )['c'] ?? 0);
            if ($storedToday >= $limit) return true; // daily limit reached — discard
        }

        // Verificar se quem fez o boost é seguido por algum utilizador local
        $hasLocal = $isRelay || (!$isKnownRelay && (bool)DB::one(
            "SELECT 1 FROM follows f
             WHERE f.following_id=? AND f.pending=0
             AND f.follower_id IN (SELECT id FROM users WHERE is_suspended=0)
             LIMIT 1",
            [$actorId]
        ));

        // Check upfront if the boosted URI is a local post (before any remote fetch)
        $isObjLocal = (bool)DB::one('SELECT 1 FROM statuses WHERE uri=? AND local=1', [$objUri]);

        // If nobody follows the booster AND the post is not local AND not a relay, skip entirely —
        // no timeline relevance, no notification needed.
        if (!$hasLocal && !$isObjLocal) return true;

        // Tentar obter o post original (pode estar localmente ou não)
        $orig = StatusModel::byUri($objUri);

        // Se não temos o post original, usar o Note inline (se disponível) ou buscar remotamente
        if (!$orig) {
            // An inline copy is only trusted when the booster's server is the note's own
            // server; otherwise the note is fetched from its origin.
            $data = self::noteDataFromOrigin($inlineNote, $objUri, $inlineNote ? $actorId : '');
            if ($data && is_string($data['id'] ?? null)) $objUri = $data['id'];
            $nt = ['Note', 'Article', 'Page', 'Question', 'Video', 'Audio', 'Event'];
            if ($data && in_array($data['type'] ?? '', $nt, true)) {
                // Guardar o post original
                $origActorId = is_string($data['attributedTo'] ?? null) ? $data['attributedTo'] : '';
                if ($origActorId) {
                    RemoteActorModel::fetch($origActorId);
                    $origId = flake_id();
                    $now2   = now_iso();
                    $replyToId  = null;
                    $replyToUid = null;
                    $inReplyTo  = $data['inReplyTo'] ?? null;
                    if ($inReplyTo && is_string($inReplyTo)) {
                        $parent = StatusModel::byUri($inReplyTo);
                        if (!$parent && !is_local(parse_url($inReplyTo, PHP_URL_HOST) ?? '')) {
                            $parent = self::fetchRemoteNote($inReplyTo, false, 2);
                        }
                        if ($parent) {
                            $replyToId  = $parent['id'];
                            $replyToUid = $parent['user_id'];
                        } else {
                            $replyToId = $inReplyTo;
                        }
                    }
                    DB::insertIgnore('statuses', [
                        'id'          => $origId,
                        'uri'         => $objUri,
                        'user_id'     => $origActorId,
                        'reply_to_id' => $replyToId,
                        'reply_to_uid'=> $replyToUid,
                        'reblog_of_id'=> null,
                        'quote_of_id' => null,
                        'title'       => self::apExtractTitle($data),
                        'content'     => self::apExtractContent($data),
                        'cw'          => self::apExtractContentWarning($data),
                        'visibility'  => self::apVisibility($data['to'] ?? [], $data['cc'] ?? []),
                        'language'    => is_array($data['contentMap'] ?? null)
                                            ? (array_key_first((array)$data['contentMap']) ?? 'en')
                                            : self::apStr($data['language'] ?? 'en', 'en'),
                        'sensitive'   => (int)($data['sensitive'] ?? false),
                        'local'       => 0,
                        'reply_count' => 0,
                        'reblog_count'=> 0,
                        'favourite_count' => 0,
                        'created_at'  => self::apTimestamp($data['published'] ?? null, $now2),
                        'updated_at'  => self::apTimestamp($data['updated'] ?? null, self::apTimestamp($data['published'] ?? null, $now2)),
                    ]);
                    // Guardar attachments do post original
                    foreach (self::apList($data['attachment'] ?? []) as $pos => $att) {
                        if (!is_array($att)) continue;
                        $url = self::attachmentUrl($att);
                        if (!$url) continue;
                        $mime = self::apStr($att['mediaType'] ?? '');
                        $type = match(true) {
                str_starts_with($mime, 'video/') => 'video',
                str_starts_with($mime, 'audio/') => 'audio',
                str_starts_with($mime, 'image/') => 'image',
                default => 'unknown',
            };
                        $mid  = uuid();
                        DB::insertIgnore('media_attachments', [
                            'id' => $mid, 'user_id' => $origActorId, 'status_id' => null,
                            'type' => $type, 'url' => $url,
                            'preview_url' => self::attachmentPreviewUrl($att, $data['preview'] ?? null) ?: $url,
                            'description' => self::attachmentDescription($att, $data['preview'] ?? null),
                            'blurhash' => self::apStr($att['blurhash'] ?? ''),
                            'width' => self::attachmentDimension($att, $data['preview'] ?? null, 'width'),
                            'height' => self::attachmentDimension($att, $data['preview'] ?? null, 'height'),
                            'created_at' => $now2,
                        ]);
                        DB::insertIgnore('status_media', ['status_id' => $origId, 'media_id' => $mid, 'position' => $pos]);
                    }
                    if ($replyToId && !str_starts_with((string)$replyToId, 'http')) {
                        DB::run('UPDATE statuses SET reply_count=reply_count+1 WHERE id=?', [$replyToId]);
                    }
                    self::reconcileRepliesForParent($origId, $objUri, $origActorId);
                    foreach (self::apList($data['tag'] ?? []) as $tag) {
                        if (!is_array($tag) || ($tag['type'] ?? '') !== 'Hashtag') continue;
                        $tagName = strtolower(ltrim($tag['name'] ?? '', '#'));
                        if (!$tagName) continue;
                        DB::insertIgnore('hashtags', ['id' => uuid(), 'name' => $tagName, 'created_at' => $now2]);
                        $ht = DB::one('SELECT id FROM hashtags WHERE name=?', [$tagName]);
                        if ($ht) DB::insertIgnore('status_hashtags', ['status_id' => $origId, 'hashtag_id' => $ht['id']]);
                    }
                    $orig = StatusModel::byUri($objUri);

                    // Resolve quoteUri of the just-stored post so the quote is visible in
                    // clients (e.g. Ivory). Without this, boosted quote posts appear without
                    // the embedded quoted content.
                    if ($orig && !$orig['quote_of_id']) {
                        $qUri = self::quoteReference($data);
                        if ($qUri) {
                            $qStatus = StatusModel::byUri($qUri)
                                ?? self::fetchRemoteNote($qUri, false, 0);
                            if ($qStatus) {
                                DB::run(
                                    'UPDATE statuses SET quote_of_id=? WHERE id=?',
                                    [$qStatus['id'], $orig['id']]
                                );
                            }
                        }
                    }
                }
            }
        }

        if (!$orig) return true;

        // Only allow boosts of public or unlisted posts
        if (!in_array($orig['visibility'], ['public', 'unlisted'])) return true;

        // Guard against duplicate processing (relay re-broadcasts, network retries, etc.)
        // Check by boost URI and by actor+original combination to prevent double-counting.
        $boostUri = $a['id'] ?? '';
        $alreadyStored = ($boostUri && StatusModel::byUri($boostUri))
            || (bool)DB::one('SELECT 1 FROM statuses WHERE user_id=? AND reblog_of_id=?', [$actorId, $orig['id']]);

        if (!$alreadyStored) {
            // Incrementar reblog_count no original (apenas uma vez por boost único)
            DB::run('UPDATE statuses SET reblog_count=reblog_count+1 WHERE id=?', [$orig['id']]);

            // Guardar o boost como status separado (aparece na timeline)
            if ($boostUri) {
                $now = now_iso();
                DB::insertIgnore('statuses', [
                    'id'              => flake_id(),
                    'uri'             => $boostUri,
                    'user_id'         => $actorId,
                    'reply_to_id'     => null,
                    'reply_to_uid'    => null,
                    'reblog_of_id'    => $orig['id'],
                    'quote_of_id'     => null,
                    'content'         => '',
                    'cw'              => '',
                    'visibility'      => $orig['visibility'],
                    'language'        => $orig['language'] ?? 'en', // NOT NULL — não pode ser null
                    'sensitive'       => 0,
                    'local'           => 0,
                    'reply_count'     => 0,
                    'reblog_count'    => 0,
                    'favourite_count' => 0,
                    'created_at'      => self::apTimestamp($a['published'] ?? null, $now),
                    'updated_at'      => self::apTimestamp($a['published'] ?? null, $now),
                ]);
            }

            // Notificação apenas se o post original é local
            $owner = UserModel::byId($orig['user_id']);
            if ($owner) {
                self::insertRemoteNotification($orig['user_id'], $actorId, 'reblog', $orig['id']);
                self::refreshRemoteNotification($orig['user_id'], $actorId, 'reblog', $orig['id']);
            }
        }

        return true;
    }


    private static function onMove(array $a, string $actorId): bool
    {
        $oldUrl = is_string($a['object'] ?? null) ? $a['object'] : ($a['object']['id'] ?? '');
        $newUrl = is_string($a['target'] ?? null) ? $a['target'] : ($a['target']['id'] ?? '');

        if (!$oldUrl || !$newUrl || $oldUrl === $newUrl) return false;
        if (!self::sameActorIdentity($oldUrl, $actorId)) return false;

        $newActor = RemoteActorModel::fetch($newUrl, true);
        if (!$newActor) return false;

        // Verify new actor claims old actor as alias (prevent hostile redirects)
        $theirAka = json_decode($newActor['also_known_as'] ?? '[]', true) ?: [];
        if (!in_array($oldUrl, $theirAka)) {
            self::log($actorId, 'Move-rejected', $a, 'alsoKnownAs verification failed');
            return false;
        }

        // Mark old remote actor as moved
        DB::run('UPDATE remote_actors SET moved_to=? WHERE id=?', [$newUrl, $oldUrl]);

        // Migrate follows: all local users who follow oldUrl now follow newUrl
        $localFollowers = DB::all(
            'SELECT f.follower_id FROM follows f
             JOIN users u ON u.id=f.follower_id
             WHERE f.following_id=? AND f.pending=0 AND u.is_suspended=0',
            [$oldUrl]
        );

        foreach ($localFollowers as $row) {
            $localUser = UserModel::byId($row['follower_id']);
            if (!$localUser) continue;
            $oldFollow = DB::one(
                'SELECT pending, notify FROM follows WHERE follower_id=? AND following_id=?',
                [$localUser['id'], $oldUrl]
            );

            $alreadyFollows = DB::one(
                'SELECT pending, notify FROM follows WHERE follower_id=? AND following_id=?',
                [$localUser['id'], $newUrl]
            );
            if (!$alreadyFollows) {
                $now     = now_iso();
                $pending = (int)$newActor['is_locked'];
                // Preserve notify preference from the old follow row
                DB::insertIgnore('follows', [
                    'id'           => uuid(),
                    'follower_id'  => $localUser['id'],
                    'following_id' => $newUrl,
                    'pending'      => $pending,
                    'notify'       => $oldFollow ? (int)$oldFollow['notify'] : 0,
                    'local'        => 0,
                    'created_at'   => $now,
                ]);
                if (!$pending) {
                    DB::run('UPDATE users SET following_count=following_count+1 WHERE id=?', [$localUser['id']]);
                }
                Delivery::queueToActor($localUser, $newActor, Builder::follow($localUser, $newUrl));
            } elseif ($oldFollow && (int)$oldFollow['notify'] && !(int)($alreadyFollows['notify'] ?? 0)) {
                DB::update(
                    'follows',
                    ['notify' => 1],
                    'follower_id=? AND following_id=?',
                    [$localUser['id'], $newUrl]
                );
            }

            // Unfollow old actor
            DB::delete('follows', 'follower_id=? AND following_id=?', [$localUser['id'], $oldUrl]);
            if ($oldFollow && !(int)$oldFollow['pending']) {
                DB::run('UPDATE users SET following_count=MAX(0,following_count-1) WHERE id=?', [$localUser['id']]);
            }

            // Note: 'move' is not a standard Mastodon notification type.
            // Clients like Ivory silently ignore unknown types, so we skip
            // creating a move notification to avoid cluttering the notification list.
        }

        return true;
    }

    // ── Helpers ──────────────────────────────────────────────

    /**
     * Safely extract a string from an AP JSON field that may arrive as a
     * language map array ({"en":"text"} or {"@value":"text"}) instead of a
     * plain string. Returns $default if the value is not usable as a string.
     */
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

    private static function apObjectId(mixed $value): string
    {
        if (is_string($value)) return trim($value);
        if (is_array($value) && is_string($value['id'] ?? null)) return trim((string)$value['id']);
        return '';
    }

    private static function quoteReference(array $obj): ?string
    {
        foreach (['quote', 'quoteUri', 'quoteUrl', '_misskey_quote'] as $field) {
            $value = self::apObjectId($obj[$field] ?? null);
            if ($value !== '') return $value;
        }
        return null;
    }

    private static function sameStatusReference(string $a, string $b): bool
    {
        $left = StatusModel::byUri($a);
        $right = StatusModel::byUri($b);
        if ($left && $right) {
            return (string)$left['id'] === (string)$right['id'];
        }

        return rtrim($a, '/') === rtrim($b, '/');
    }

    /**
     * Extract content from an AP object, with fallbacks for different platforms:
     * - Standard: obj.content (Note, Article)
     * - Lemmy: obj.name (Page type uses title instead of content)
     * - Multilingual: obj.contentMap (PeerTube, multilingual servers)
     */
    private static function apExtractContent(array $obj): string
    {
        $content = self::apStr($obj['content'] ?? '');
        if ($content !== '') return $content;
        // contentMap fallback: servers may send only contentMap without content
        if (is_array($obj['contentMap'] ?? null)) {
            foreach ($obj['contentMap'] as $text) {
                if (is_string($text) && $text !== '') return $text;
            }
        }
        // Lemmy Page type: uses 'name' (title) instead of 'content'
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

    /**
     * Normalise inbound AP timestamps to canonical UTC with millisecond suffix.
     * This keeps text-based SQLite ordering stable across timezones and malformed inputs.
     */
    private static function apTimestamp(mixed $value, string $default): string
    {
        $raw = self::apStr($value, '');
        if ($raw === '') return $default;
        try {
            $dt = new \DateTimeImmutable($raw);
            if ((int)$dt->format('U') > time() + 300) {
                return $default;
            }
            return $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s.v\Z');
        } catch (\Throwable) {
            return $default;
        }
    }

    /**
     * Normalise ActivityPub fields that may be either a single object or an array.
     *
     * @return array<int,mixed>
     */
    private static function apList(mixed $value): array
    {
        if (!is_array($value)) return [];
        return array_is_list($value) ? $value : [$value];
    }

    private static function objectAttributedToMatchesActor(array $obj, string $actorId): bool
    {
        if ($actorId === '' || !array_key_exists('attributedTo', $obj)) return true;

        foreach (self::objectAttributedActorIds($obj) as $id) {
            if (self::sameActorIdentity($id, $actorId)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private static function objectAttributedActorIds(array $obj): array
    {
        if (!array_key_exists('attributedTo', $obj)) return [];

        $ids = [];
        $attributedTo = $obj['attributedTo'];
        $items = is_string($attributedTo) ? [$attributedTo] : self::apList($attributedTo);
        foreach ($items as $item) {
            $id = is_string($item)
                ? $item
                : (is_array($item) ? (string)($item['id'] ?? '') : '');
            $id = trim($id);
            if ($id !== '') $ids[] = $id;
        }

        return array_values(array_unique($ids));
    }

    /**
     * Extract the best usable URL from an AP attachment object.
     * Handles both a plain string URL and the PeerTube/Lemmy format where
     * "url" is an array of typed Link objects:
     *   [{"type":"Link","mediaType":"video/mp4","href":"https://..."},...]
     */
    private static function attachmentUrl(array $att): string
    {
        $raw = $att['url'] ?? $att['href'] ?? '';
        if (is_string($raw)) return $raw;
        if (!is_array($raw)) return '';
        // Prefer playable media types over HTML/torrent links
        $fallback = '';
        foreach ($raw as $link) {
            if (!is_array($link)) {
                if (is_string($link) && !$fallback) $fallback = $link;
                continue;
            }
            $href = $link['href'] ?? $link['url'] ?? '';
            if (!$href || !is_string($href)) continue;
            $mt = $link['mediaType'] ?? $link['mimeType'] ?? '';
            if (str_starts_with($mt, 'video/') || str_starts_with($mt, 'audio/') || str_starts_with($mt, 'image/')) {
                return $href;
            }
            if (!$fallback) $fallback = $href;
        }
        return $fallback;
    }

    private static function attachmentPreviewUrl(array $att, mixed $preview = null): string
    {
        $candidate = is_array($preview) ? self::attachmentUrl($preview) : '';
        if ($candidate !== '') return $candidate;

        foreach (['preview', 'icon', 'image'] as $key) {
            if (!is_array($att[$key] ?? null)) continue;
            $candidate = self::attachmentUrl($att[$key]);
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

    private static function apVisibility(mixed $to, mixed $cc): string
    {
        // JSON-LD allows to/cc as a single string or an array; normalise both cases
        if (is_string($to)) $to = [$to];
        if (is_string($cc)) $cc = [$cc];
        if (!is_array($to)) $to = [];
        if (!is_array($cc)) $cc = [];

        // Some servers (Pleroma/Akkoma) send the JSON-LD compact form "as:Public" or
        // "Public" instead of the full URI. Normalise all known aliases.
        $pubAliases = [
            'https://www.w3.org/ns/activitystreams#Public',
            'as:Public',
            'Public',
        ];
        $isPublic = static fn(array $arr): bool =>
            (bool)array_intersect($pubAliases, $arr);

        if ($isPublic($to))  return 'public';
        if ($isPublic($cc))  return 'unlisted';
        foreach (array_merge($to, $cc) as $t) {
            if (is_string($t) && str_ends_with($t, '/followers')) return 'private';
        }
        return 'direct';
    }

    private static function normalizeRequestMeta(array $requestMeta, string $method, string $path, array $headers): array
    {
        return [
            'method' => strtoupper(trim((string)($requestMeta['method'] ?? $method))),
            'path' => trim((string)($requestMeta['path'] ?? $path)),
            'host' => trim((string)($requestMeta['host'] ?? ($headers['host'] ?? ''))),
            'remote_ip' => trim((string)($requestMeta['remote_ip'] ?? '')),
            'retry_of' => trim((string)($requestMeta['retry_of'] ?? '')),
            'retry_reason' => trim((string)($requestMeta['retry_reason'] ?? '')),
        ];
    }

    private static function log(string $actor, string $type, array $activity, string $error = '', array $headers = [], array $sigDebug = [], array $requestMeta = [], string $disposition = ''): void
    {
        try {
            $requestMeta = self::normalizeRequestMeta($requestMeta, 'POST', '/inbox', $headers);
            $disposition = in_array($disposition, ['accepted', 'rejected', 'ignored'], true)
                ? $disposition
                : ($error !== '' ? 'rejected' : 'accepted');
            $sigHeaders = [];
            foreach (['signature', 'signature-input', 'digest', 'content-digest', 'date', 'host', 'user-agent', 'content-type'] as $name) {
                $value = trim((string)($headers[$name] ?? ''));
                if ($value !== '') $sigHeaders[$name] = $value;
            }
            if ($requestMeta['retry_of'] !== '' || $requestMeta['retry_reason'] !== '') {
                $sigDebug['retry'] = array_filter([
                    'of' => $requestMeta['retry_of'],
                    'reason' => $requestMeta['retry_reason'],
                ], static fn ($value): bool => $value !== '');
            }
            DB::insert('inbox_log', [
                'id'         => uuid(),
                'actor_url'  => $actor,
                'type'       => $type,
                'raw_json'   => json_encode($activity),
                'error'      => $error,
                'sig_headers'=> json_encode($sigHeaders, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'sig_debug'  => json_encode($sigDebug, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'request_method' => $requestMeta['method'],
                'request_path' => $requestMeta['path'],
                'request_host' => $requestMeta['host'],
                'remote_ip'  => $requestMeta['remote_ip'],
                'disposition' => $disposition,
                'created_at' => now_iso(),
            ]);
        } catch (\Throwable) { /* non-fatal */ }
    }
}
