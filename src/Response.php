<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * An answer Session wants to give instead of letting the request through:
 * status, headers and body. send() writes it; a framework with a response
 * object of its own reads the properties instead.
 */
final class Response
{
    /** @param array<int,array{0:string,1:string}> $headers name/value pairs (Set-Cookie may repeat) */
    public function __construct(
        public readonly int $status,
        public readonly array $headers = [],
        public readonly string $body = ''
    ) {
    }

    public static function redirect(string $location): self
    {
        return new self(302, [
            ['Location', $location], ['Content-Type', 'text/plain'], ['Cache-Control', 'no-store'],
        ], 'Redirecting…');
    }

    /**
     * @param array<string,mixed>                $data
     * @param array<int,array{0:string,1:string}> $headers
     */
    public static function json(int $status, array $data, array $headers = []): self
    {
        return new self($status, array_merge([['Content-Type', 'application/json']], $headers),
            (string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    public static function html(int $status, string $html): self
    {
        return new self($status, [['Content-Type', 'text/html; charset=utf-8']], $html);
    }

    public function withHeader(string $name, string $value): self
    {
        return new self($this->status, array_merge($this->headers, [[$name, $value]]), $this->body);
    }

    /** The first header of that name (case-insensitive), or null. */
    public function header(string $name): ?string
    {
        foreach ($this->headers as [$n, $value]) {
            if (strcasecmp($n, $name) === 0) {
                return $value;
            }
        }
        return null;
    }

    /** @return string[] every Set-Cookie value */
    public function cookies(): array
    {
        $out = [];
        foreach ($this->headers as [$n, $value]) {
            if (strcasecmp($n, 'Set-Cookie') === 0) {
                $out[] = $value;
            }
        }
        return $out;
    }

    public function send(): void
    {
        foreach ($this->headers as [$name, $value]) {
            header($name . ': ' . $value, strcasecmp($name, 'Set-Cookie') !== 0);
        }
        // After the headers: header('Location: …') would set a 302 of its own.
        http_response_code($this->status);
        echo $this->body;
    }
}
