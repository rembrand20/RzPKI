<?php
namespace RzPKI;

/** Kleine view-helpers */
function csrf_field(): string
{
    return '<input type="hidden" name="_token" value="' . e(App::csrf()) . '">';
}

function status_pill(string $st): string
{
    [$cls, $label] = match ($st) {
        'valid', 'issued' => ['p-ok', $st === 'valid' ? 'Geldig' : 'Uitgegeven'],
        'pending' => ['p-warn', 'Pending'],
        'revoked', 'rejected', 'failed' => ['p-err', ['revoked' => 'Ingetrokken', 'rejected' => 'Afgewezen', 'failed' => 'Mislukt'][$st]],
        'expired' => ['p-mute', 'Verlopen'],
        'canceled' => ['p-mute', 'Geannuleerd'],
        'running' => ['p-ok', 'Draait'],
        'exited', 'stopped', 'created' => ['p-mute', 'Uit'],
        'absent' => ['p-mute', 'Niet geïnstalleerd'],
        default => ['p-mute', $st],
    };
    return "<span class=\"pill $cls\">" . e($label) . '</span>';
}

function kind_label(string $k): string
{
    return Templates::label($k);
}

function san_list(array $s): string
{
    return e(implode(', ', array_merge($s['dns'] ?? [], $s['ip'] ?? [], $s['email'] ?? [])));
}

/** Invoer voor de root-sleutel: bestand kiezen of inhoud plakken. */
function vault_key_fields(bool $required = false): void
{
    echo '<label>Root-sleutel <span class="hint">het .key-bestand dat je bij de installatie hebt bewaard (ML-KEM-1024 + X25519)</span></label>'
        . '<input type="file" name="vault_key_file" accept=".key,.txt,.pem"' . '>'
        . '<details><summary class="small">of plak de inhoud</summary><textarea name="vault_key" class="mono" rows="6" '
        . 'placeholder="-----BEGIN RZPKI VAULT KEY-----"></textarea></details>'
        . ($required ? '<p class="small mute">De sleutel gaat alleen in het geheugen naar de root-container en wordt nergens opgeslagen.</p>' : '');
}

/** Upload/plakveld voor de kluissleutel van de sleutelkluis. */
function kv_key_fields(string $name = 'kv_key', string $label = 'Kluissleutel'): void
{
    echo '<label>' . e($label) . ' <span class="hint">het .key-bestand van de sleutelkluis · alleen in het geheugen gebruikt</span></label>'
        . '<input type="file" name="' . e($name) . '_file" accept=".key,.txt,.pem">'
        . '<details><summary class="small">of plak de inhoud</summary><textarea name="' . e($name) . '" class="mono" rows="6" '
        . 'placeholder="-----BEGIN RZPKI KEYVAULT KEY-----"></textarea></details>';
}

/**
 * Downloadpaneel met schuifjes ($mode: request, cert of bulk); staat binnen een <form>, app.js werkt "Je krijgt" bij.
 * $keyMode: '' (geen sleutel), owner (accountwachtwoord), legacy (downloadwachtwoord van een
 * oude aanvraag), vault (beheerder met kluissleutel), unlinked (sleutel bestaat maar is niet te openen).
 */
function download_panel(string $mode, string $name, string $keyMode = '', string $subtitle = '', ?array $tpl = null): void
{
    $s = App::settings();
    $hasKey = in_array($keyMode, ['owner', 'legacy', 'vault'], true);
    $def = ($tpl['dl'] ?? []) + Bundle::OPTIONS;
    $once = $hasKey && ($tpl['export'] ?? '') === 'once';
    $sw = function (string $k, string $title, string $sub, bool $badge = false) use ($def) {
        $on = !empty($def[$k]) ? ' checked' : '';
        echo '<label class="sw"><span class="t"><b>' . e($title) . ($badge ? ' <span class="once">eenmalig</span>' : '') . '</b><span>'
            . e($sub) . '</span></span><span class="tg"><input type="checkbox" name="' . $k . '" value="1" data-k="' . $k . '"' . $on
            . '><i></i></span></label>';
    };
    echo '<div class="dl" data-dl="' . e($mode) . '" data-name="' . e($name) . '" data-key="' . ($hasKey ? '1' : '0')
        . '" data-pref="rzpki-download' . ($tpl ? '-' . e($tpl['slug']) : '') . '">';
    echo '<div class="cols"><div><p class="sub">Wat</p>';
    $sw('crt', $mode === 'bulk' ? 'Certificaten' : 'Certificaat', $subtitle ?: 'het certificaat zelf');
    $sw('ica', 'Intermediate CA', $s['ica_cn'] . ' — servers sturen deze mee');
    $sw('root', 'Root CA', $s['root_cn'] . ' — meestal al op het apparaat');
    if ($hasKey) {
        $sw('key', $mode === 'bulk' ? 'Privésleutels' : 'Privésleutel', $mode === 'bulk'
            ? 'van je eigen certificaten die in de sleutelkluis staan'
            : ($once ? 'staat versleuteld klaar · na het downloaden van de server gewist' : 'staat versleuteld in de sleutelkluis · zo vaak als je wilt'), $once);
    }
    echo '</div><div><p class="sub">Formaat <span class="mute">(meerdere mag)</span></p>';
    $sw('pem', 'PEM', 'Linux, nginx, Apache, Home Assistant');
    $sw('pfx', 'PFX / PKCS#12', 'Windows, IIS — AES-256 (Server 2019+)');
    $sw('der', 'DER (.cer)', 'alleen certificaten — macOS, Java, apparaten');
    $sw('merge', 'PEM samenvoegen', 'één fullchain.pem in plaats van losse bestanden');
    echo '</div></div>';
    echo '<p class="sub" style="margin-top:14px">Je krijgt</p><ul class="files" data-files></ul>';
    echo '<p class="small err-c" data-dl-err hidden></p>';
    if ($keyMode === 'unlinked') {
        echo '<div class="flash warn" style="margin-top:12px">De privésleutel staat in de sleutelkluis, maar is niet meer aan je account gekoppeld '
            . '(je wachtwoord is door een beheerder opnieuw ingesteld). Vraag een beheerder om je sleutels opnieuw te koppelen.</div>';
    }
    if ($hasKey) {
        echo '<div data-keybox><div class="row" style="margin-top:12px"><div>';
        if ($keyMode === 'vault') {
            echo '<label>Kluissleutel <span class="hint">het .key-bestand van de sleutelkluis · wordt alleen in het geheugen gebruikt</span></label>'
                . '<input type="file" name="kv_key_file" accept=".key,.pem,.txt">';
        } elseif ($keyMode === 'legacy') {
            echo '<label>Downloadwachtwoord <span class="hint">gekozen bij deze (oude) aanvraag · daarna gaat de sleutel de kluis in en gebruik je je accountwachtwoord</span></label>'
                . '<input type="password" name="unlock_password" autocomplete="off">';
        } else {
            echo '<label>Je accountwachtwoord <span class="hint">ontgrendelt de sleutel · alleen in het geheugen ontsleuteld</span></label>'
                . '<input type="password" name="unlock_password" autocomplete="current-password">';
        }
        echo '</div><div data-keyenc><label>Sleutel als PEM</label><select name="keyenc" data-k="keyenc"><option value="0">onversleuteld (nginx, Home Assistant)</option>'
            . '<option value="1">versleuteld met een wachtwoord (PKCS#8)</option></select></div></div>';
        if ($once) {
            echo '<div class="flash warn" style="margin-top:10px"><b>Eenmalig:</b> dit template wist de sleutel direct na het downloaden van de server. '
                . 'Zet nu alle formaten aan die je nodig hebt.</div>';
        }
        echo '</div>';
    }
    echo '<div data-pfxpw hidden><div class="row" style="margin-top:12px"><div><label><span data-pwlabel>PFX-wachtwoord</span> '
        . '<span class="hint" data-pwhint data-opt="optioneel; leeg = zonder wachtwoord" data-req="verplicht met sleutel · min. 8 tekens">optioneel; leeg = zonder wachtwoord</span></label>'
        . '<input type="password" name="pfx_password" autocomplete="new-password"></div><div></div></div></div>';
    echo '</div>';
}
