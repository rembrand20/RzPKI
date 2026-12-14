<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Pushmeldingen via Pushover (https://pushover.net), naast de mail. Eén ontvanger (gebruikers- of groepssleutel),
 * bedoeld voor de beheerder: per soort melding aan of uit. Token en sleutel staan versleuteld in de instellingen.
 */
final class Pushover
{
    public const API = 'https://api.pushover.net/1/messages.json';
    /** Soorten (dezelfde als bij de mail) met standaardstand en prioriteit (-1 stil, 0 normaal, 1 hoog). */
    public const KINDS = [
        'notify_requests' => [true, 0], 'notify_access' => [true, 0], 'notify_system' => [true, 1],
        'notify_expiry' => [true, 0], 'notify_network' => [true, 0], 'notify_weekly' => [false, -1], 'notify_decisions' => [false, -1],
    ];
    public const KEY_RE = '/^[A-Za-z0-9]{30}$/';

    public static function defaults(): array
    {
        $d = ['po_token' => '', 'po_user' => '', 'po_device' => '', 'po_last_error' => ''];
        foreach (self::KINDS as $k => [$on]) {
            $d['po_' . $k] = $on ? '1' : '0';
        }
        return $d;
    }

    public static function configured(): bool
    {
        return App::setting('po_token') !== '' && App::setting('po_user') !== '';
    }

    public static function enabled(string $kind): bool
    {
        return self::configured() && App::setting('po_' . $kind) === '1';
    }

    /** Melding versturen als deze soort aan staat. Fouten komen in het auditlog, nooit bij de aanroeper. */
    public static function notify(string $kind, string $title, string $body): void
    {
        if (!self::enabled($kind)) {
            return;
        }
        try {
            self::send(self::config(), $title, $body, self::KINDS[$kind][1] ?? 0);
            App::audit('push_sent', $title, 'system');
            if (App::setting('po_last_error') !== '') {
                App::saveSettings(['po_last_error' => '']);
            }
        } catch (\Throwable $e) {
            App::audit('push_failed', $title . ': ' . $e->getMessage(), 'system');
            App::saveSettings(['po_last_error' => date('d-m-Y H:i') . ' ' . mb_substr($e->getMessage(), 0, 300)]);
        }
    }

    public static function config(): array
    {
        return ['token' => App::unseal(App::setting('po_token')), 'user' => App::unseal(App::setting('po_user')),
            'device' => App::setting('po_device')];
    }

    /**
     * @param array{token: string, user: string, device: string} $c
     * @return string request-id van Pushover
     */
    public static function send(array $c, string $title, string $body, int $priority = 0): string
    {
        if (!preg_match(self::KEY_RE, $c['token']) || !preg_match(self::KEY_RE, $c['user'])) {
            throw new \RuntimeException('API-token en gebruikerssleutel zijn allebei 30 letters en cijfers.');
        }
        // de eerste link in de tekst wordt een knop in de melding
        $url = preg_match('#https?://\S+#', $body, $m) ? rtrim($m[0], '.,)') : '';
        // de link wordt een knop: haal hem (en een los label als "Bekijken:") uit de tekst
        $msg = trim($url !== '' ? preg_replace('/^[^\n:]{0,40}:[ \t]*$/m', '', str_replace($url, '', $body)) : $body);
        $f = ['token' => $c['token'], 'user' => $c['user'], 'title' => mb_substr(Brand::NAME . ': ' . $title, 0, 250),
            'message' => mb_substr($msg !== '' ? preg_replace("/\n{3,}/", "\n\n", $msg) : $title, 0, 1024), 'priority' => (string)$priority];
        if ($url !== '' && strlen($url) <= 512) {
            $f += ['url' => $url, 'url_title' => 'Openen in ' . Brand::NAME];
        }
        if ($c['device'] !== '') {
            $f['device'] = $c['device'];
        }
        $ch = curl_init(getenv('PUSHOVER_API') ?: self::API);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => http_build_query($f), CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15, CURLOPT_CONNECTTIMEOUT => 8]);
        $res = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($res === false) {
            throw new \RuntimeException("Pushover niet bereikbaar: $err");
        }
        $j = json_decode((string)$res, true) ?: [];
        if ($code !== 200 || ($j['status'] ?? 0) !== 1) {
            $why = implode(' ', array_map('strval', (array)($j['errors'] ?? []))) ?: "HTTP $code";
            throw new \RuntimeException("Pushover weigert: $why");
        }
        return (string)($j['request'] ?? '');
    }
}
