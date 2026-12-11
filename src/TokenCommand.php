<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * `solis-token`: prints a Bearer for a data endpoint, traded from an API key,
 * so a curl script changes one line. The key is read from SOLIS_API_KEY or
 * --key-file, never from the command line (it would show in `ps`).
 */
final class TokenCommand
{
    public const USAGE = <<<'TEXT'
        Usage: solis-token (--endpoint URL | --token-url URL | --identity URL --tenant T --application A) [--key-file PATH] [--header]

        Trades the API key in SOLIS_API_KEY (or --key-file) for a Bearer at identity
        and prints it. --endpoint asks the data endpoint where its token route is.

        TEXT;

    private const VALUES = ['endpoint', 'token-url', 'identity', 'tenant', 'application', 'key-file'];

    /**
     * @param string[]              $argv    without the command's name
     * @param resource              $out
     * @param resource              $err
     * @param array<string,mixed>   $options passed to BearerClient (test seams)
     * @return int 0 printed a token, 1 no token, 2 bad usage
     */
    public static function run(array $argv, $out, $err, array $options = []): int
    {
        try {
            $opts = self::parse($argv);
            if (isset($opts['help'])) {
                fwrite($out, self::USAGE);
                return 0;
            }
            $key = self::apiKey($opts);
            if (!isset($opts['endpoint']) && !isset($opts['token-url'])
                && !isset($opts['identity'], $opts['tenant'], $opts['application'])) {
                throw new \InvalidArgumentException('say where to trade the key: --endpoint, --token-url, or --identity --tenant --application');
            }
        } catch (\InvalidArgumentException $e) {
            fwrite($err, 'solis-token: ' . $e->getMessage() . "\n" . self::USAGE);
            return 2;
        }

        try {
            $client = isset($opts['endpoint'])
                ? BearerClient::discover($opts['endpoint'], $key, $options)
                : new BearerClient($key, [
                    'token_url'    => $opts['token-url'] ?? '',
                    'identity_url' => $opts['identity'] ?? '',
                    'tenant'       => $opts['tenant'] ?? '',
                    'application'  => $opts['application'] ?? '',
                ] + $options);
            fwrite($out, (isset($opts['header']) ? 'Authorization: Bearer ' : '') . $client->token() . "\n");
            return 0;
        } catch (Exception $e) {
            fwrite($err, 'solis-token: ' . $e->getMessage() . "\n");
            return 1;
        }
    }

    /**
     * @param string[] $argv
     * @return array<string,string>
     */
    private static function parse(array $argv): array
    {
        $opts = [];
        while ($argv !== []) {
            $arg = array_shift($argv);
            if ($arg === '-h' || $arg === '--help') {
                return ['help' => '1'];
            }
            if ($arg === '--header') {
                $opts['header'] = '1';
                continue;
            }
            [$name, $value] = array_pad(explode('=', $arg, 2), 2, null);
            $name = str_starts_with($name, '--') ? substr($name, 2) : '';
            if (!in_array($name, self::VALUES, true)) {
                // Not echoed: it may be the key.
                throw new \InvalidArgumentException('unexpected argument (the key goes in SOLIS_API_KEY or --key-file, not on the command line)');
            }
            $value ??= array_shift($argv);
            if ($value === null || $value === '') {
                throw new \InvalidArgumentException("--$name needs a value");
            }
            $opts[$name] = $value;
        }
        return $opts;
    }

    /** @param array<string,string> $opts */
    private static function apiKey(array $opts): string
    {
        if (isset($opts['key-file'])) {
            $key = @file_get_contents($opts['key-file']);
            if ($key === false) {
                throw new \InvalidArgumentException('cannot read the key file');
            }
        } else {
            $key = (string) getenv('SOLIS_API_KEY');
        }
        if (trim($key) === '') {
            throw new \InvalidArgumentException('no API key: set SOLIS_API_KEY or give --key-file');
        }
        return trim($key);
    }
}
