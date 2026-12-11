<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * A script's way to a data endpoint (the data API, /_sparql, search): those
 * take `Authorization: Bearer` only, so the script trades its API key at
 * identity and sends the Bearer. Kept until shortly before it expires; a 401
 * for a token that stopped holding drops it and retries once with a new one.
 *
 *   $client = BearerClient::discover('https://data.example/kadoc/todo', getenv('SOLIS_API_KEY'));
 *   $lists  = json_decode($client->get('https://data.example/kadoc/todo/todo_lists')['body'], true);
 *   $client->post($url, ['json' => ['title' => 'x']]);
 *
 * The token route comes from `token_url`; from `identity_url`, `tenant` and
 * `application`; or from discover(), which asks the endpoint. discover() sends
 * the key to the address the endpoint names: use it with endpoints you trust.
 */
final class BearerClient
{
    private string $tokenUrl;
    private string $apiKey;
    private int $timeoutMs;
    private TokenExchange $exchange;

    /** @var callable(string,string,array<int,string>,?string,int):array{0:int,1:string,2:array<string,string>} */
    private $http;

    /**
     * @param array{token_url?:string, identity_url?:string, tenant?:string,
     *   application?:string, timeout?:int, cache_dir?:string,
     *   exchange?:TokenExchange, http?:callable} $options
     *   http is a test seam: fn(method, url, headers[], body, timeoutMs): [status, body, headers]
     */
    public function __construct(string $apiKey, array $options = [])
    {
        $this->apiKey = trim($apiKey);
        if ($this->apiKey === '') {
            throw new Exception('api_key is required');
        }
        $this->tokenUrl  = (string) ($options['token_url'] ?? '') !== '' ? (string) $options['token_url'] : self::route($options);
        $timeout         = (int) ($options['timeout'] ?? 10);
        $this->timeoutMs = $timeout * 1000;
        $this->http      = $options['http'] ?? Http::request(...);
        $this->exchange  = $options['exchange'] ?? new TokenExchange(['timeout' => $timeout]
            + (isset($options['cache_dir']) ? ['cache_dir' => (string) $options['cache_dir']] : []));
    }

    /**
     * Asks the endpoint where its token route is: a token that cannot hold
     * gets a 401 naming `token_url`. Throws Exception when it does not say.
     *
     * @param array<string,mixed> $options as the constructor's
     */
    public static function discover(string $endpoint, string $apiKey, array $options = []): self
    {
        $http = $options['http'] ?? Http::request(...);
        [$status, $body] = $http('GET', $endpoint, ['Authorization: Bearer -', 'Accept: application/json'],
            null, (int) ($options['timeout'] ?? 10) * 1000);
        $data = $status === 401 ? json_decode($body, true) : null;
        $url  = is_array($data) && is_string($data['token_url'] ?? null) ? $data['token_url'] : '';
        if ($url === '') {
            throw new Exception("$endpoint does not name its token route (HTTP $status)");
        }
        return new self($apiKey, ['token_url' => $url] + $options);
    }

    public function tokenUrl(): string
    {
        return $this->tokenUrl;
    }

    /** A Bearer for the application, fresh enough to use now. */
    public function token(): string
    {
        try {
            return $this->exchange->forApiKey($this->apiKey, $this->tokenUrl);
        } catch (Exception $e) {
            throw new Exception("identity gave no token at {$this->tokenUrl}: " . $e->getMessage(), $e->getCode(), $e);
        }
    }

    /** @return string[] for any other HTTP client */
    public function headers(): array
    {
        return ['Authorization: Bearer ' . $this->token()];
    }

    /**
     * The request with the Bearer; a 401 is retried once with a new token.
     *
     * @param array{headers?:array<int,string>, body?:string, json?:mixed} $options
     * @return array{status:int, body:string, headers:array<string,string>}
     */
    public function request(string $method, string $url, array $options = []): array
    {
        $answer = $this->send($method, $url, $options);
        if ($answer['status'] !== 401) {
            return $answer;
        }
        $this->exchange->forget($this->apiKey, $this->tokenUrl);
        return $this->send($method, $url, $options);
    }

    /** @param array<string,mixed> $options */
    public function get(string $url, array $options = []): array { return $this->request('GET', $url, $options); }

    /** @param array<string,mixed> $options */
    public function head(string $url, array $options = []): array { return $this->request('HEAD', $url, $options); }

    /** @param array<string,mixed> $options */
    public function post(string $url, array $options = []): array { return $this->request('POST', $url, $options); }

    /** @param array<string,mixed> $options */
    public function put(string $url, array $options = []): array { return $this->request('PUT', $url, $options); }

    /** @param array<string,mixed> $options */
    public function patch(string $url, array $options = []): array { return $this->request('PATCH', $url, $options); }

    /** @param array<string,mixed> $options */
    public function delete(string $url, array $options = []): array { return $this->request('DELETE', $url, $options); }

    /**
     * @param array<string,mixed> $options
     * @return array{status:int, body:string, headers:array<string,string>}
     */
    private function send(string $method, string $url, array $options): array
    {
        $headers = array_merge((array) ($options['headers'] ?? []), $this->headers());
        $body    = isset($options['body']) ? (string) $options['body'] : null;
        if (array_key_exists('json', $options)) {
            $body      = json_encode($options['json'], JSON_THROW_ON_ERROR);
            $headers[] = 'Content-Type: application/json';
        }
        [$status, $answer, $got] = ($this->http)($method, $url, $headers, $body, $this->timeoutMs) + [2 => []];
        return ['status' => $status, 'body' => $answer, 'headers' => $got];
    }

    /** @param array<string,mixed> $options */
    private static function route(array $options): string
    {
        $missing = array_filter(['identity_url', 'tenant', 'application'],
            static fn (string $k): bool => trim((string) ($options[$k] ?? '')) === '');
        if ($missing !== []) {
            throw new Exception('give token_url, or identity_url, tenant and application (missing ' . implode(', ', $missing) . ')');
        }
        return rtrim((string) $options['identity_url'], '/') . '/' . rawurlencode((string) $options['tenant'])
            . '/' . rawurlencode((string) $options['application']) . '/auth/token';
    }
}
