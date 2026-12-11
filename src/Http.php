<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * One HTTP request over ext-curl, redirects not followed. Throws Exception
 * when there is no answer.
 *
 * @internal
 */
final class Http
{
    /**
     * @param string[] $headers
     * @return array{0:int,1:string,2:array<string,string>} status, body, headers (lower-case names)
     */
    public static function request(string $method, string $url, array $headers = [], ?string $body = null,
        int $timeoutMs = 5000, int $connectMs = 2000): array
    {
        $got = [];
        $ch  = curl_init($url);
        if ($ch === false) {
            throw new Exception("cannot request $url");
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST     => $method,
            CURLOPT_NOBODY            => $method === 'HEAD',
            CURLOPT_HTTPHEADER        => $headers,
            CURLOPT_RETURNTRANSFER    => true,
            CURLOPT_FOLLOWLOCATION    => false,
            CURLOPT_PROTOCOLS         => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_NOSIGNAL          => true, // timeouts below a second
            CURLOPT_CONNECTTIMEOUT_MS => min($connectMs, $timeoutMs),
            CURLOPT_TIMEOUT_MS        => $timeoutMs,
            CURLOPT_HEADERFUNCTION    => static function ($_, string $line) use (&$got): int {
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) {
                    $got[strtolower(trim($parts[0]))] = trim($parts[1]);
                }
                return strlen($line);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        } elseif ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, '');
        }
        $answer = curl_exec($ch);
        if ($answer === false) {
            throw new Exception("$method $url failed: " . curl_error($ch));
        }
        return [(int) curl_getinfo($ch, CURLINFO_HTTP_CODE), (string) $answer, $got];
    }
}
