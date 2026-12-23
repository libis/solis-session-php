<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * Query parameters of a URL, edited in place: the other parameters keep their
 * order and spelling (parse_str would rewrite names holding dots or brackets).
 *
 * @internal
 */
final class Url
{
    /**
     * Whether a path means what it says: no `.` or `..` segment and no
     * backslash, written out or percent-encoded. A path that is open because of
     * how it starts must be plain as well: `/css/../admin` is `/admin`.
     */
    public static function isPlainPath(string $path): bool
    {
        return preg_match('#(\\A|/|%2f)(\\.|%2e){1,2}(/|%2f|\\z)|\\\\|%5c#i', $path) === 0;
    }

    /** The last value of query parameter $name, or null. */
    public static function param(string $url, string $name): ?string
    {
        $found = null;
        foreach (self::pairs($url) as $pair) {
            [$key, $value] = array_pad(explode('=', $pair, 2), 2, '');
            if (urldecode($key) === $name) {
                $found = urldecode($value);
            }
        }
        return $found;
    }

    public static function without(string $url, string ...$names): string
    {
        $query = self::pairs($url);
        $kept  = array_filter($query, static fn (string $pair): bool
            => !in_array(urldecode(explode('=', $pair, 2)[0]), $names, true));
        return count($kept) === count($query) ? $url : self::build($url, $kept);
    }

    public static function with(string $url, string $name, string $value): string
    {
        $url = self::without($url, $name);
        return self::build($url, array_merge(self::pairs($url), [urlencode($name) . '=' . urlencode($value)]));
    }

    /** @return string[] */
    private static function pairs(string $url): array
    {
        $query = explode('?', explode('#', $url, 2)[0], 2)[1] ?? '';
        return $query === '' ? [] : explode('&', $query);
    }

    /** @param string[] $pairs */
    private static function build(string $url, array $pairs): string
    {
        [$rest, $fragment] = array_pad(explode('#', $url, 2), 2, null);
        $base = explode('?', $rest, 2)[0];
        return $base . ($pairs === [] ? '' : '?' . implode('&', $pairs)) . ($fragment === null ? '' : '#' . $fragment);
    }
}
