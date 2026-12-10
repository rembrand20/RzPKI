<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Minimale QR-code-generator (byte-modus, foutcorrectie M, versie 1-10) die een SVG maakt.
 * Genoeg voor een otpauth://-link; zo hoeft er niets naar een externe dienst.
 */
final class Qr
{
    /** versie => [EC-codewoorden per blok, [aantal blokken, datawoorden per blok], ...] (niveau M) */
    private const BLOCKS = [
        1 => [10, [1, 16]], 2 => [16, [1, 28]], 3 => [26, [1, 44]], 4 => [18, [2, 32]], 5 => [24, [2, 43]],
        6 => [16, [4, 27]], 7 => [18, [4, 31]], 8 => [22, [2, 38], [2, 39]], 9 => [22, [3, 36], [2, 37]],
        10 => [26, [4, 43], [1, 44]],
    ];
    private const ALIGN = [1 => [], 2 => [6, 18], 3 => [6, 22], 4 => [6, 26], 5 => [6, 30], 6 => [6, 34],
        7 => [6, 22, 38], 8 => [6, 24, 42], 9 => [6, 26, 46], 10 => [6, 28, 50]];

    private int $n;
    /** @var array<int, array<int, int>> */
    private array $m = [];
    /** @var array<int, array<int, bool>> */
    private array $fn = [];

    public static function svg(string $text, int $px = 6): string
    {
        $q = new self($text);
        $quiet = 4;
        $size = ($q->n + 2 * $quiet) * $px;
        $d = '';
        for ($y = 0; $y < $q->n; $y++) {
            for ($x = 0; $x < $q->n; $x++) {
                if ($q->m[$y][$x]) {
                    $d .= 'M' . ($x + $quiet) . ' ' . ($y + $quiet) . 'h1v1h-1z';
                }
            }
        }
        $v = $q->n + 2 * $quiet;
        return '<svg xmlns="http://www.w3.org/2000/svg" class="qr" width="' . $size . '" height="' . $size
            . '" viewBox="0 0 ' . $v . ' ' . $v . '" shape-rendering="crispEdges" role="img" aria-label="QR-code">'
            . '<rect width="' . $v . '" height="' . $v . '" fill="#fff"/><path d="' . $d . '" fill="#000"/></svg>';
    }

    /** @return array<int, array<int, int>> matrix (voor tests) */
    public static function matrix(string $text): array
    {
        return (new self($text))->m;
    }

    private function __construct(string $text)
    {
        $len = strlen($text);
        $ver = 0;
        foreach (self::BLOCKS as $v => $b) {
            $cap = 0;
            foreach (array_slice($b, 1) as [$cnt, $dw]) {
                $cap += $cnt * $dw;
            }
            if (4 + ($v < 10 ? 8 : 16) + 8 * $len <= 8 * $cap) {
                $ver = $v;
                break;
            }
        }
        if (!$ver) {
            throw new \RuntimeException('Tekst te lang voor QR-code');
        }
        $this->n = 17 + 4 * $ver;
        $data = $this->codewords($text, $ver);
        $this->placeFunctions($ver);
        $this->placeData($data);
        $best = null;
        $bestScore = PHP_INT_MAX;
        $base = $this->m;
        for ($mask = 0; $mask < 8; $mask++) {
            $this->m = $base;
            $this->applyMask($mask);
            $this->placeFormat($mask);
            $score = $this->penalty();
            if ($score < $bestScore) {
                $bestScore = $score;
                $best = $this->m;
            }
        }
        $this->m = $best;
    }

    /** Data + Reed-Solomon, geïnterleaved. @return int[] */
    private function codewords(string $text, int $ver): array
    {
        $b = self::BLOCKS[$ver];
        $ecLen = $b[0];
        $groups = array_slice($b, 1);
        $total = 0;
        foreach ($groups as [$cnt, $dw]) {
            $total += $cnt * $dw;
        }
        $bits = '0100' . str_pad(decbin(strlen($text)), $ver < 10 ? 8 : 16, '0', STR_PAD_LEFT);
        foreach (str_split($text) as $ch) {
            $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
        }
        $bits .= str_repeat('0', min(4, 8 * $total - strlen($bits)));
        $bits .= str_repeat('0', (8 - strlen($bits) % 8) % 8);
        $bytes = array_map('bindec', str_split($bits, 8));
        for ($i = 0; count($bytes) < $total; $i++) {
            $bytes[] = $i % 2 ? 0x11 : 0xEC;
        }
        $dataBlocks = [];
        $ecBlocks = [];
        $pos = 0;
        $gen = self::rsGenerator($ecLen);
        foreach ($groups as [$cnt, $dw]) {
            for ($i = 0; $i < $cnt; $i++) {
                $blk = array_slice($bytes, $pos, $dw);
                $pos += $dw;
                $dataBlocks[] = $blk;
                $ecBlocks[] = self::rsRemainder($blk, $gen);
            }
        }
        $out = [];
        $maxDw = max(array_map('count', $dataBlocks));
        for ($i = 0; $i < $maxDw; $i++) {
            foreach ($dataBlocks as $blk) {
                if (isset($blk[$i])) {
                    $out[] = $blk[$i];
                }
            }
        }
        for ($i = 0; $i < $ecLen; $i++) {
            foreach ($ecBlocks as $blk) {
                $out[] = $blk[$i];
            }
        }
        return $out;
    }

    private static function gfMul(int $a, int $b): int
    {
        $r = 0;
        while ($b) {
            if ($b & 1) {
                $r ^= $a;
            }
            $a <<= 1;
            if ($a & 0x100) {
                $a ^= 0x11D;
            }
            $b >>= 1;
        }
        return $r;
    }

    /** @return int[] generatorpolynoom (hoogste graad eerst, zonder leidende 1) */
    private static function rsGenerator(int $deg): array
    {
        $g = [1];
        $root = 1;
        for ($i = 0; $i < $deg; $i++) {
            $ng = array_fill(0, count($g) + 1, 0);
            foreach ($g as $j => $c) {
                $ng[$j] ^= $c;
                $ng[$j + 1] ^= self::gfMul($c, $root);
            }
            $g = $ng;
            $root = self::gfMul($root, 2);
        }
        return array_slice($g, 1);
    }

    /** @param int[] $data @param int[] $gen @return int[] */
    private static function rsRemainder(array $data, array $gen): array
    {
        $res = array_fill(0, count($gen), 0);
        foreach ($data as $b) {
            $f = $b ^ array_shift($res);
            $res[] = 0;
            foreach ($gen as $i => $c) {
                $res[$i] ^= self::gfMul($c, $f);
            }
        }
        return $res;
    }

    private function set(int $x, int $y, int $v, bool $fn = true): void
    {
        $this->m[$y][$x] = $v;
        if ($fn) {
            $this->fn[$y][$x] = true;
        }
    }

    private function placeFunctions(int $ver): void
    {
        $n = $this->n;
        for ($y = 0; $y < $n; $y++) {
            $this->m[$y] = array_fill(0, $n, 0);
            $this->fn[$y] = array_fill(0, $n, false);
        }
        foreach ([[0, 0], [$n - 7, 0], [0, $n - 7]] as [$fx, $fy]) {
            for ($dy = -1; $dy <= 7; $dy++) {
                for ($dx = -1; $dx <= 7; $dx++) {
                    $x = $fx + $dx;
                    $y = $fy + $dy;
                    if ($x < 0 || $y < 0 || $x >= $n || $y >= $n) {
                        continue;
                    }
                    $in = $dx >= 0 && $dx <= 6 && $dy >= 0 && $dy <= 6;
                    $dark = $in && ($dx === 0 || $dx === 6 || $dy === 0 || $dy === 6 || ($dx >= 2 && $dx <= 4 && $dy >= 2 && $dy <= 4));
                    $this->set($x, $y, $dark ? 1 : 0);
                }
            }
        }
        for ($i = 8; $i < $n - 8; $i++) {
            $this->set($i, 6, $i % 2 ? 0 : 1);
            $this->set(6, $i, $i % 2 ? 0 : 1);
        }
        $al = self::ALIGN[$ver];
        $last = count($al) - 1;
        foreach ($al as $i => $ay) {
            foreach ($al as $j => $ax) {
                if (($i === 0 && $j === 0) || ($i === 0 && $j === $last) || ($i === $last && $j === 0)) {
                    continue; // overlapt een finder
                }
                for ($dy = -2; $dy <= 2; $dy++) {
                    for ($dx = -2; $dx <= 2; $dx++) {
                        $this->set($ax + $dx, $ay + $dy, (max(abs($dx), abs($dy)) !== 1) ? 1 : 0);
                    }
                }
            }
        }
        // gereserveerd voor formaatinformatie + vaste donkere module
        for ($i = 0; $i < 9; $i++) {
            $this->fn[8][$i] = $this->fn[$i][8] = true;
        }
        for ($i = 0; $i < 8; $i++) {
            $this->fn[8][$n - 1 - $i] = $this->fn[$n - 1 - $i][8] = true;
        }
        $this->set(8, $n - 8, 1);
        if ($ver >= 7) {
            $rem = $ver;
            for ($i = 0; $i < 12; $i++) {
                $rem = ($rem << 1) ^ (($rem >> 11) * 0x1F25);
            }
            $bits = ($ver << 12) | $rem;
            for ($i = 0; $i < 18; $i++) {
                $bit = ($bits >> $i) & 1;
                $a = $n - 11 + $i % 3;
                $b = intdiv($i, 3);
                $this->set($a, $b, $bit);
                $this->set($b, $a, $bit);
            }
        }
    }

    /** @param int[] $data */
    private function placeData(array $data): void
    {
        $n = $this->n;
        $bitIdx = 0;
        $total = count($data) * 8;
        for ($right = $n - 1; $right >= 1; $right -= 2) {
            if ($right === 6) {
                $right = 5;
            }
            for ($vert = 0; $vert < $n; $vert++) {
                for ($j = 0; $j < 2; $j++) {
                    $x = $right - $j;
                    $upward = (($right + 1) & 2) === 0;
                    $y = $upward ? $n - 1 - $vert : $vert;
                    if (!$this->fn[$y][$x] && $bitIdx < $total) {
                        $this->m[$y][$x] = ($data[$bitIdx >> 3] >> (7 - ($bitIdx & 7))) & 1;
                        $bitIdx++;
                    }
                }
            }
        }
    }

    private function applyMask(int $mask): void
    {
        for ($y = 0; $y < $this->n; $y++) {
            for ($x = 0; $x < $this->n; $x++) {
                if ($this->fn[$y][$x]) {
                    continue;
                }
                $inv = match ($mask) {
                    0 => ($x + $y) % 2 === 0,
                    1 => $y % 2 === 0,
                    2 => $x % 3 === 0,
                    3 => ($x + $y) % 3 === 0,
                    4 => (intdiv($x, 3) + intdiv($y, 2)) % 2 === 0,
                    5 => $x * $y % 2 + $x * $y % 3 === 0,
                    6 => ($x * $y % 2 + $x * $y % 3) % 2 === 0,
                    default => (($x + $y) % 2 + $x * $y % 3) % 2 === 0,
                };
                if ($inv) {
                    $this->m[$y][$x] ^= 1;
                }
            }
        }
    }

    private function placeFormat(int $mask): void
    {
        $n = $this->n;
        $data = (0b00 << 3) | $mask; // niveau M = 00
        $rem = $data;
        for ($i = 0; $i < 10; $i++) {
            $rem = ($rem << 1) ^ (($rem >> 9) * 0x537);
        }
        $bits = (($data << 10) | $rem) ^ 0x5412;
        $g = fn(int $i) => ($bits >> $i) & 1;
        for ($i = 0; $i <= 5; $i++) {
            $this->m[$i][8] = $g($i);
        }
        $this->m[7][8] = $g(6);
        $this->m[8][8] = $g(7);
        $this->m[8][7] = $g(8);
        for ($i = 9; $i < 15; $i++) {
            $this->m[8][14 - $i] = $g($i);
        }
        for ($i = 0; $i < 8; $i++) {
            $this->m[8][$n - 1 - $i] = $g($i);
        }
        for ($i = 8; $i < 15; $i++) {
            $this->m[$n - 15 + $i][8] = $g($i);
        }
        $this->m[$n - 8][8] = 1;
    }

    private function penalty(): int
    {
        $n = $this->n;
        $m = $this->m;
        $score = 0;
        $lines = [];
        for ($i = 0; $i < $n; $i++) {
            $lines[] = $m[$i];
            $lines[] = array_column($m, $i);
        }
        foreach ($lines as $line) {
            $run = 1;
            for ($i = 1; $i <= $n; $i++) {
                if ($i < $n && $line[$i] === $line[$i - 1]) {
                    $run++;
                } else {
                    if ($run >= 5) {
                        $score += $run - 2;
                    }
                    $run = 1;
                }
            }
            $s = implode('', $line);
            $score += 40 * (substr_count($s, '10111010000') + substr_count($s, '00001011101'));
        }
        for ($y = 0; $y < $n - 1; $y++) {
            for ($x = 0; $x < $n - 1; $x++) {
                $c = $m[$y][$x];
                if ($c === $m[$y][$x + 1] && $c === $m[$y + 1][$x] && $c === $m[$y + 1][$x + 1]) {
                    $score += 3;
                }
            }
        }
        $dark = 0;
        foreach ($m as $row) {
            $dark += array_sum($row);
        }
        $score += intdiv(abs($dark * 20 - $n * $n * 10), $n * $n) * 10;
        return $score;
    }
}
