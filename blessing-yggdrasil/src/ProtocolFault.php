<?php

declare(strict_types=1);

namespace BlessingYggdrasil;

use RuntimeException;

/** Protocol-safe errors only. Never pass request data or a previous exception. */
final class ProtocolFault extends RuntimeException
{
    private function __construct(public readonly int $status, public readonly string $protocolError, string $message)
    {
        parent::__construct($message);
    }

    public static function bad(): self
    {
        return new self(400, 'IllegalArgumentException', 'Invalid request.');
    }

    public static function credentials(): self
    {
        return new self(403, 'ForbiddenOperationException', 'Invalid credentials. Invalid username or password.');
    }

    public static function token(): self
    {
        return new self(403, 'ForbiddenOperationException', 'Invalid token.');
    }

    public static function alreadyBound(): self
    {
        return new self(400, 'IllegalArgumentException', 'Access token already has a profile assigned.');
    }

    public static function profileLimit(): self
    {
        return new self(400, 'IllegalArgumentException', 'Too many profiles for this account.');
    }

    public static function limited(): self
    {
        return new self(429, 'TooManyRequestsException', 'Too many requests.');
    }

    public static function unavailable(): self
    {
        return new self(503, 'ServiceUnavailableException', 'Yggdrasil service unavailable.');
    }
}
