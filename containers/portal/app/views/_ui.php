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
