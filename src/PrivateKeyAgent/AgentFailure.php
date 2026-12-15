<?php declare(strict_types=1);

/**
 * Copyright 2026 SURFnet B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

namespace Surfnet\SamlBundle\PrivateKeyAgent;

use SimpleSAML\XMLSecurity\Exception\AgentProtocolException;
use SimpleSAML\XMLSecurity\Exception\AgentSignatureMismatchException;
use SimpleSAML\XMLSecurity\Exception\AgentUnavailableException;
use SimpleSAML\XMLSecurity\Exception\AuthenticationException;
use SimpleSAML\XMLSecurity\Exception\AuthorizationException;
use SimpleSAML\XMLSecurity\Exception\InvalidArgumentException;
use SimpleSAML\XMLSecurity\Exception\InvalidRequestException;
use SimpleSAML\XMLSecurity\Exception\MissingTokenException;
use SimpleSAML\XMLSecurity\Exception\PrivateKeyAgentExceptionInterface;
use SimpleSAML\XMLSecurity\Exception\UnknownKeyException;
use SimpleSAML\XMLSecurity\Exception\UnsupportedAlgorithmException;
use Surfnet\SamlBundle\Exception\PrivateKeyAgentException;
use Throwable;

/**
 * Replaces a failure of an agent operation by one that is safe to log and to show on error pages.
 *
 * The replacement has no previous exception and its stack trace starts outside the agent client, so neither can hold
 * a bearer token, an agent response or an HTTP request. Agent exceptions of xml-security keep their class, because
 * callers distinguish failures by it.
 *
 * @internal
 * @SuppressWarnings("PHPMD.CouplingBetweenObjects")
 */
final class AgentFailure
{
    /**
     * xml-security throws these with fixed messages, such as the HTTP status, that never quote a token or response.
     */
    private const array AGENT_EXCEPTIONS = [
        AgentProtocolException::class,
        AgentSignatureMismatchException::class,
        AgentUnavailableException::class,
        AuthenticationException::class,
        AuthorizationException::class,
        InvalidRequestException::class,
        MissingTokenException::class,
        UnknownKeyException::class,
    ];

    /**
     * Other xml-security exceptions with such messages, for example for a malformed token.
     */
    private const array OTHER_EXCEPTIONS = [
        InvalidArgumentException::class,
        UnsupportedAlgorithmException::class,
    ];

    public static function redact(Throwable $failure): PrivateKeyAgentExceptionInterface&Throwable
    {
        // Exact classes only: the message of an application's own subclass is unknown.
        $class = $failure::class;
        if (in_array($class, self::AGENT_EXCEPTIONS, true)) {
            return new $class($failure->getMessage());
        }
        if (in_array($class, self::OTHER_EXCEPTIONS, true)) {
            return new PrivateKeyAgentException($failure->getMessage());
        }

        // An anonymous class name continues after a NUL byte with the path of its source file.
        return new PrivateKeyAgentException(sprintf(
            'The private key agent operation failed with an unexpected %s',
            strstr($class . "\0", "\0", true)
        ));
    }
}
