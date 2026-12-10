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

    /** Stuurt een bestand naar de agent (backup uploaden). */
    public function upload(string $path, string $file): array
    {
        $fh = fopen($file, 'rb');
        $ch = curl_init('http://agent/v1/' . ltrim($path, '/'));
        curl_setopt_array($ch, [CURLOPT_UNIX_SOCKET_PATH => $this->socket, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 1800,
            CURLOPT_UPLOAD => true, CURLOPT_INFILE => $fh, CURLOPT_INFILESIZE => filesize($file),
            CURLOPT_HTTPHEADER => ['Content-Type: application/octet-stream', 'Expect:']]);
        $res = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        fclose($fh);
        $j = json_decode((string)$res, true);
        if (!is_array($j) || $code >= 400) {
            throw new HttpError(400, (string)($j['error'] ?? 'Uploaden naar de agent mislukt'));
        }
        return $j;
    }

    /** Geeft de uitvoer van de agent direct door aan de browser (backup downloaden). */
    public function passthru(string $path): bool
    {
        $ch = curl_init('http://agent/v1/' . ltrim($path, '/'));
        $ok = true;
        curl_setopt_array($ch, [CURLOPT_UNIX_SOCKET_PATH => $this->socket, CURLOPT_TIMEOUT => 1800,
            CURLOPT_WRITEFUNCTION => function ($c, $data) use (&$ok) {
                if (curl_getinfo($c, CURLINFO_RESPONSE_CODE) !== 200) {
                    $ok = false;
                    return 0;
                }
                echo $data;
                return strlen($data);
            }]);
        curl_exec($ch);
        curl_close($ch);
        return $ok;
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
