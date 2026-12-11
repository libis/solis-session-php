<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * The signing keys could not be fetched: no verdict about a token, unlike
 * every other Exception. LobbyGate fails open on it.
 */
final class JwksUnavailableException extends Exception
{
}
