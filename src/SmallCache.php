<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Small values kept for a while: in memory, and with a directory in files
 * there, which is what survives across PHP-FPM requests.
 *
 * @internal
 */
final class SmallCache
{
    /** @var array<string,array{value:mixed,until:int}> */
    private array $memory = [];

    public function __construct(private ?string $dir = null)
    {
        $this->dir = $dir === null || $dir === '' ? null : rtrim($dir, '/');
    }

    /** [value], or null when there is none (so a cached null is told apart). */
    public function get(string $key): ?array
    {
        $entry = $this->memory[$key] ?? $this->read($key);
        return $entry !== null && time() < $entry['until'] ? [$entry['value']] : null;
    }

    public function set(string $key, mixed $value, int $ttl): void
    {
        $this->memory[$key] = $entry = ['value' => $value, 'until' => time() + $ttl];
        if ($this->dir === null) {
            return;
        }
        $path = $this->path($key);
        $tmp  = $path . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, (string) json_encode($entry)) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $path);
        }
    }

    /** @return array{value:mixed,until:int}|null */
    private function read(string $key): ?array
    {
        if ($this->dir === null || !is_file($this->path($key))) {
            return null;
        }
        $data = json_decode((string) @file_get_contents($this->path($key)), true);
        return is_array($data) && array_key_exists('value', $data) && isset($data['until'])
            ? ['value' => $data['value'], 'until' => (int) $data['until']] : null;
    }

    private function path(string $key): string
    {
        return $this->dir . '/solis_cache_' . hash('sha256', $key) . '.json';
    }
}
