<?php

declare(strict_types=1);

namespace Solis\Session;

/**
 * An invitation refused or failed. getCode() is the HTTP status (0 when the
 * request never got an answer); reason() identity's refusal code (no_seats,
 * role_not_held, foreign_app, already_pending, …) when it sent one.
 */
final class InvitationsException extends Exception
{
    public function __construct(string $message, int $status = 0, private ?string $reason = null)
    {
        parent::__construct($message, $status);
    }

    public function reason(): ?string
    {
        return $this->reason;
    }
}
