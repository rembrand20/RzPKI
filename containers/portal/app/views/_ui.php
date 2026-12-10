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
    return ['web' => 'Web', 'client' => 'Client', 'code' => 'Code signing'][$k] ?? $k;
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

/**
 * Downloadpaneel met schuifjes. $mode: 'request' (eventueel met sleutel), 'cert' of 'bulk' (zonder sleutel).
 * Staat binnen een <form>; de lijst "Je krijgt" wordt door app.js bijgewerkt.
 */
function download_panel(string $mode, string $name, bool $hasKey = false, string $subtitle = ''): void
{
    $s = App::settings();
    $sw = function (string $k, string $title, string $sub, bool $badge = false) {
        $on = Bundle::OPTIONS[$k] ? ' checked' : '';
        echo '<label class="sw"><span class="t"><b>' . e($title) . ($badge ? ' <span class="once">eenmalig</span>' : '') . '</b><span>'
            . e($sub) . '</span></span><span class="tg"><input type="checkbox" name="' . $k . '" value="1" data-k="' . $k . '"' . $on
            . '><i></i></span></label>';
    };
    echo '<div class="dl" data-dl="' . e($mode) . '" data-name="' . e($name) . '" data-key="' . ($hasKey ? '1' : '0') . '">';
    echo '<div class="cols"><div><p class="sub">Wat</p>';
    $sw('crt', $mode === 'bulk' ? 'Certificaten' : 'Certificaat', $subtitle ?: 'het certificaat zelf');
    $sw('ica', 'Intermediate CA', $s['ica_cn'] . ' — servers sturen deze mee');
    $sw('root', 'Root CA', $s['root_cn'] . ' — meestal al op het apparaat');
    if ($hasKey) {
        $sw('key', 'Privésleutel', 'staat versleuteld klaar · daarna van de server gewist', true);
    }
    echo '</div><div><p class="sub">Formaat <span class="mute">(meerdere mag)</span></p>';
    $sw('pem', 'PEM', 'Linux, nginx, Apache, Home Assistant');
    $sw('pfx', 'PFX / PKCS#12', 'Windows, IIS — AES-256 (Server 2019+)');
    $sw('der', 'DER (.cer)', 'alleen certificaten — macOS, Java, apparaten');
    $sw('merge', 'PEM samenvoegen', 'één fullchain.pem in plaats van losse bestanden');
    echo '</div></div>';
    echo '<p class="sub" style="margin-top:14px">Je krijgt</p><ul class="files" data-files></ul>';
    echo '<p class="small err-c" data-dl-err hidden></p>';
    if ($hasKey) {
        echo '<div data-keybox><div class="row" style="margin-top:12px">'
            . '<div><label>Downloadwachtwoord <span class="hint">gekozen bij de aanvraag · ontsleutelt de sleutel en beveiligt de PFX</span></label>'
            . '<input type="password" name="key_password" autocomplete="off"></div>'
            . '<div><label>Sleutel als PEM</label><select name="keyenc" data-k="keyenc"><option value="0">onversleuteld (nginx, Home Assistant)</option>'
            . '<option value="1">versleuteld met het downloadwachtwoord (PKCS#8)</option></select></div></div>'
            . '<div class="flash err" style="margin-top:10px"><b>Let op: de privésleutel kan maar één keer.</b> Zet nu alle formaten aan die je nodig hebt; '
            . 'direct na het downloaden wordt de sleutel van de server gewist.</div>'
            . '<label class="check"><input type="checkbox" name="confirm_once" data-confirm-once> Ik begrijp dat de privésleutel hierna <b>niet</b> opnieuw te downloaden is</label></div>';
    }
    echo '<div data-pfxpw' . ($hasKey ? ' hidden' : '') . '><div class="row" style="margin-top:12px"><div><label>PFX-wachtwoord <span class="hint">optioneel; leeg = zonder wachtwoord</span></label>'
        . '<input type="password" name="pfx_password" autocomplete="off"></div><div></div></div></div>';
    echo '</div>';
}
