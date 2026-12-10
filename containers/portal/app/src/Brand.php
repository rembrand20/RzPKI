<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Logo en iconen van Rz//PKI: dezelfde tegel, hetzelfde schild en "Rz" als Rz//Sense, met rechtsboven een hangslot.
 * Woordmerk in Orbitron (SIL OFL, public/assets/fonts/). Bronbestanden: brand/ in de repository.
 * De technische naam blijft rzpki (map, containers, CLI, database).
 */
final class Brand
{
    public const NAME = 'Rz//PKI';
    public const SLOGAN = 'Trust, issued.';
    private const VERSION = '1';
    private static int $n = 0;

    public static function icon(string $attr = ''): string
    {
        $id = 'rzp' . (++self::$n);
        return '<svg viewBox="0 0 120 120"' . $attr . '><defs>'
            . '<linearGradient id="' . $id . 't" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1c3170"/><stop offset="1" stop-color="#0e1838"/></linearGradient>'
            . '<linearGradient id="' . $id . 'l" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="#2f6bff"/><stop offset="1" stop-color="#22e3ff"/></linearGradient></defs>'
            . sprintf('<rect x="3" y="3" width="114" height="114" rx="28" fill="url(#%1$st)" stroke="url(#%1$sl)" stroke-width="2.5"/><path class="rz-sh" d="M54 22 L82 31 V54 C82 74 70 88 54 96 C38 88 26 74 26 54 V31 Z" fill="#17306e" stroke="url(#%1$sl)" stroke-width="4.5" stroke-linejoin="round"/><path d="M50.79 67.0 45.90 61.16H50.23L54.29 65.95V67.0ZM37.77 67.0V50.46H51.00Q51.91 50.46 52.66 50.91Q53.42 51.35 53.87 52.11Q54.33 52.87 54.33 53.77V58.13Q54.33 59.03 53.87 59.78Q53.42 60.54 52.66 60.99Q51.91 61.44 51.00 61.44L41.08 61.46V67.0ZM41.21 58.10H50.84Q50.90 58.10 50.94 58.07Q50.98 58.03 50.98 57.97V53.90Q50.98 53.85 50.94 53.81Q50.90 53.77 50.84 53.77H41.21Q41.16 53.77 41.12 53.81Q41.08 53.85 41.08 53.90V57.97Q41.08 58.03 41.12 58.07Q41.16 58.10 41.21 58.10ZM56.70 67.0V63.54L65.24 56.93H56.70V53.66H70.23V57.11L61.69 63.72H70.23V67.0Z" fill="#ffffff"/><path class="rz-lk" d="M86 24v-5a7 7 0 0 1 14 0v5" fill="none" stroke="#22e3ff" stroke-width="4.5" stroke-linecap="round"/><rect x="81" y="24" width="24" height="18" rx="4" fill="#22e3ff"/><circle cx="93" cy="31.5" r="2.6" fill="#0e1838"/><path d="M93 33v4" stroke="#0e1838" stroke-width="2.6" stroke-linecap="round"/>', $id) . '</svg>';
    }

    /** Icoon + woordmerk (+ slogan bij $big) */
    public static function logo(bool $big = false): string
    {
        return '<span class="rz-logo' . ($big ? ' big' : '') . '" role="img" aria-label="Rz//PKI">'
            . self::icon(' class="rz-icon" aria-hidden="true"')
            . '<span class="rz-word" aria-hidden="true"><span class="rz-name">Rz<i>//</i>PKI</span>'
            . '<span class="rz-slogan">' . self::SLOGAN . '</span></span></span>';
    }

    /** Favicon, iconen, manifest en lettertype (in <head>) */
    public static function head(): string
    {
        $v = self::VERSION;
        return '<link rel="icon" href="/favicon.ico?v=' . $v . '" sizes="32x32">'
            . '<link rel="icon" href="/favicon.svg?v=' . $v . '" type="image/svg+xml">'
            . '<link rel="icon" href="/icon-192.png?v=' . $v . '" sizes="192x192" type="image/png">'
            . '<link rel="apple-touch-icon" href="/apple-touch-icon.png?v=' . $v . '">'
            . '<link rel="manifest" href="/manifest.webmanifest?v=' . $v . '">'
            . '<link rel="preload" href="/assets/fonts/orbitron.woff2" as="font" type="font/woff2" crossorigin>'
            . '<meta name="theme-color" content="#0e1838">';
    }

    /** Bewegende HUD-achtergrond voor inloggen en eerste installatie (alleen CSS, staat stil bij prefers-reduced-motion) */
    public static function hudBg(): string
    {
        $parts = '';
        $x = 7;
        for ($i = 0; $i < 40; $i++) {
            $x = ($x * 73 + 41) % 997;
            $parts .= '<i style="left:' . round($x / 9.97, 1) . '%;animation-delay:-' . (($x * 7) % 140) / 10 . 's;animation-duration:'
                . (9 + ($x % 70) / 10) . 's;opacity:' . (0.3 + ($x % 60) / 100) . '"></i>';
        }
        $bars = '';
        for ($i = 0; $i < 14; $i++) {
            $bars .= '<rect x="' . ($i * 14) . '" y="-40" width="8" height="40" style="animation-delay:-' . (($i * 37) % 120) / 100 . 's"/>';
        }
        $secure = !empty($_SERVER['HTTPS']);
        return '<div class="rz-hud" aria-hidden="true"><div class="rz-hud-floor"></div><div class="rz-hud-hor"></div><div class="rz-hud-scan"></div>'
            . '<div class="rz-hud-parts">' . $parts . '</div>'
            . '<i class="rz-hud-c tl"></i><i class="rz-hud-c tr"></i><i class="rz-hud-c bl"></i><i class="rz-hud-c br"></i>'
            . '<span class="rz-hud-t tl">RZ//PKI // TRUST CHAIN</span>'
            . '<span class="rz-hud-t tr' . ($secure ? '' : ' warn') . '">' . ($secure ? 'HTTPS · ENCRYPTED' : 'HTTP · NOT ENCRYPTED') . '</span>'
            . '<span class="rz-hud-t bl">ROOT CA · OFFLINE</span><span class="rz-hud-t br">ISSUING CA · ONLINE</span>'
            . '<svg class="rz-hud-eq" viewBox="0 -44 200 48">' . $bars . '<path d="M0 0H196"/></svg>'
            . '<svg class="rz-hud-dial" viewBox="-60 -60 120 120"><circle r="54"/><circle class="d1" r="36"/><path class="d2" d="M0 -54A54 54 0 0 1 54 0"/></svg></div>';
    }
}
