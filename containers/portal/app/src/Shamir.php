<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Shamir's secret sharing over GF(256), per byte. Gebruikt om de root-passphrase te verdelen in n delen
 * waarvan er k nodig zijn (bijv. 2 van 3). Minder dan k delen zeggen niets over de passphrase.
 * Het portal slaat de passphrase en de delen nergens op; ze bestaan alleen in het geheugen van één verzoek.
 *
 * Formaat van een deel: RZPKI-SSS1-<set>-<k>-<x>-<hex>-<controle>
 *   set = 8 hex (zelfde voor alle delen van één verdeling), k = benodigd aantal, x = nummer van het deel (1..n),
 *   hex = de deelwaarden, controle = eerste 6 hex van sha256 over de rest (typefouten vinden).
 */
final class Shamir
{
    private static array $exp = [];
    private static array $log = [];

    private static function tables(): void
    {
        if (self::$exp) {
            return;
        }
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            self::$exp[$i] = $x;
            self::$log[$x] = $i;
            // vermenigvuldigen met generator 3 in GF(2^8) met polynoom x^8+x^4+x^3+x+1 (0x11b)
            $x2 = $x << 1;
            if ($x2 & 0x100) {
                $x2 ^= 0x11b;
            }
            $x = $x2 ^ $x;
        }
        for ($i = 255; $i < 512; $i++) {
            self::$exp[$i] = self::$exp[$i - 255];
        }
    }

    private static function mul(int $a, int $b): int
    {
        return $a === 0 || $b === 0 ? 0 : self::$exp[self::$log[$a] + self::$log[$b]];
    }

    private static function div(int $a, int $b): int
    {
        if ($b === 0) {
            throw new \DivisionByZeroError('GF(256): delen door 0');
        }
        return $a === 0 ? 0 : self::$exp[self::$log[$a] + 255 - self::$log[$b]];
    }

    /** @return string[] n delen */
    public static function split(string $secret, int $k, int $n): array
    {
        self::tables();
        if ($k < 2 || $n < $k || $n > 9) {
            throw new HttpError(400, 'Kies k (2 of meer) en n (k tot 9).');
        }
        $len = strlen($secret);
        if ($len < 1 || $len > 250) {
            throw new HttpError(400, 'De passphrase is te lang (max. 250 tekens).');
        }
        // lengte verbergen: 1 byte lengte + passphrase + willekeurige opvulling tot een veelvoud van 32 (min. 64)
        $size = max(64, (int)ceil(($len + 1) / 32) * 32);
        $data = chr($len) . $secret . ($size > $len + 1 ? random_bytes($size - $len - 1) : "");
        $set = bin2hex(random_bytes(4));
        $ys = array_fill(1, $n, '');
        for ($i = 0; $i < $size; $i++) {
            $coef = [ord($data[$i])];
            for ($j = 1; $j < $k; $j++) {
                $coef[] = random_int(0, 255);
            }
            for ($x = 1; $x <= $n; $x++) {
                // Horner: f(x) = c0 + c1 x + ... in GF(256)
                $y = 0;
                for ($j = $k - 1; $j >= 0; $j--) {
                    $y = self::mul($y, $x) ^ $coef[$j];
                }
                $ys[$x] .= chr($y);
            }
        }
        $out = [];
        foreach ($ys as $x => $y) {
            $body = "RZPKI-SSS1-$set-$k-$x-" . bin2hex($y);
            $out[] = $body . '-' . substr(hash('sha256', $body), 0, 6);
        }
        return $out;
    }

    /**
     * Delen uit vrije tekst (een per regel, of gewoon achter elkaar geplakt).
     * @return array<int, array{set: string, k: int, x: int, y: string}>
     */
    public static function parse(string $text): array
    {
        preg_match_all('/RZPKI-SSS1-[0-9a-f]{8}-[2-9]-[1-9]-[0-9a-f]+-[0-9a-f]{6}/i', $text, $m);
        if (!$m[0]) {
            throw new HttpError(400, 'Geen Shamir-delen gevonden. Een deel begint met RZPKI-SSS1-.');
        }
        $out = [];
        foreach ($m[0] as $s) {
            $s = strtolower($s);
            $p = explode('-', $s);
            $body = implode('-', array_slice($p, 0, 6));
            if (substr(hash('sha256', strtoupper(substr($body, 0, 10)) . substr($body, 10)), 0, 6) !== $p[6]) {
                throw new HttpError(400, "Deel {$p[4]} klopt niet (typefout?): de controlecode past niet.");
            }
            if (strlen($p[5]) % 2) {
                throw new HttpError(400, "Deel {$p[4]} is onvolledig.");
            }
            $out[(int)$p[4]] = ['set' => $p[2], 'k' => (int)$p[3], 'x' => (int)$p[4], 'y' => (string)hex2bin($p[5])];
        }
        return $out;
    }

    public static function combine(string $text): string
    {
        self::tables();
        $shares = self::parse($text);
        $first = reset($shares);
        foreach ($shares as $s) {
            if ($s['set'] !== $first['set'] || $s['k'] !== $first['k'] || strlen($s['y']) !== strlen($first['y'])) {
                throw new HttpError(400, 'De delen horen niet bij dezelfde verdeling.');
            }
        }
        if (count($shares) < $first['k']) {
            throw new HttpError(400, "Er zijn {$first['k']} verschillende delen nodig; je gaf er " . count($shares) . '.');
        }
        $use = array_slice($shares, 0, $first['k']);
        $size = strlen($first['y']);
        $data = '';
        for ($i = 0; $i < $size; $i++) {
            // Lagrange-interpolatie in x = 0
            $v = 0;
            foreach ($use as $a) {
                $num = 1;
                $den = 1;
                foreach ($use as $b) {
                    if ($a['x'] !== $b['x']) {
                        $num = self::mul($num, $b['x']);
                        $den = self::mul($den, $a['x'] ^ $b['x']);
                    }
                }
                $v ^= self::mul(ord($a['y'][$i]), self::div($num, $den));
            }
            $data .= chr($v);
        }
        $len = ord($data[0]);
        if ($len < 1 || $len > $size - 1) {
            throw new HttpError(400, 'De delen leveren geen geldige passphrase op.');
        }
        return substr($data, 1, $len);
    }

    /** Set-id van geplakte delen (om te tonen welke verdeling het is). */
    public static function setOf(string $text): string
    {
        $p = self::parse($text);
        return (string)(reset($p)['set'] ?? '');
    }
}
