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
