<?php
declare(strict_types=1);

namespace RzPKI;

/** HTTP-over-Unix-socket client voor rzpki-agent op de host. */
final class Agent
{
    public function __construct(private string $socket) {}

    public function available(): bool
    {
        return file_exists($this->socket);
    }

    public function call(string $path, ?array $body = null, int $timeout = 300): array
    {
        if (!$this->available()) {
            throw new \RuntimeException('De host-agent is niet bereikbaar (draait rzpki-agent.service?)');
        }
        $ch = curl_init('http://agent/v1/' . ltrim($path, '/'));
        $opts = [
            CURLOPT_UNIX_SOCKET_PATH => $this->socket,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $timeout,
        ];
        if ($body !== null) {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_SLASHES);
            $opts[CURLOPT_HTTPHEADER] = ['Content-Type: application/json'];
        }
        curl_setopt_array($ch, $opts);
        $res = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($res === false) {
            throw new \RuntimeException("Agent-fout: $err");
        }
        $j = json_decode((string)$res, true);
        if (!is_array($j)) {
            throw new \RuntimeException('Onverwacht antwoord van agent');
        }
        if ($code >= 400 && $code < 500) {
            // validatie- of statusfout van de agent: netjes aan de gebruiker tonen
            throw new HttpError($code === 409 ? 409 : 400, (string)($j['error'] ?? "Agent gaf HTTP $code"));
        }
        if ($code >= 500) {
            throw new \RuntimeException($j['error'] ?? "Agent gaf HTTP $code");
        }
        return $j;
    }

    public function status(): array
    {
        try {
            return $this->call('status', null, 20);
        } catch (\Throwable $e) {
            return ['error' => $e->getMessage(), 'containers' => [], 'root' => ['installed' => false]];
        }
    }
}
