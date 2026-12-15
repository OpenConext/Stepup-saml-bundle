<?php

/**
 * Copyright 2014 SURFnet bv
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

namespace Surfnet\SamlBundle\SAML2;

use BadMethodCallException;
use Dom\Element;
use Dom\XMLDocument;
use DOMElement;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use SimpleSAML\SAML2\Compat\AbstractContainer;
use Surfnet\SamlBundle\Exception\InvalidArgumentException;

/**
 * Container that is required so that we can make the SAML2 lib work.
 * This container is set as the container in the SurfnetSamlBundle::boot() method
 */
class BridgeContainer extends AbstractContainer
{
    /**
     * Upper bound, in bytes, for inflating a deflated SAML message (HTTP-Redirect binding).
     * Real AuthnRequests are a few KiB; anything larger is treated as a decompression bomb.
     */
    final public const INFLATE_SIZE_LIMIT = 100 * 1024;

    /**
     * @param list<string> $forbiddenVerificationAlgorithms See getForbiddenVerificationAlgorithms()
     */
    public function __construct(
        private readonly LoggerInterface $logger,
        private readonly ClockInterface $clock,
        private readonly array $forbiddenVerificationAlgorithms = [],
    ) {
    }

    /**
     * Signature algorithms that are rejected on received messages, in addition to the blacklist.
     *
     * @return list<string>
     */
    public function getForbiddenVerificationAlgorithms(): array
    {
        return $this->forbiddenVerificationAlgorithms;
    }

    /**
     * Forbids the given algorithms for both signature and encryption operations.
     *
     * @param array<mixed>|null $algos Algorithm URIs to forbid, or null to use each factory's own default.
     */
    public function setBlacklistedAlgorithms(?array $algos): void
    {
        if ($algos === null) {
            $this->blacklistedEncryptionAlgorithms = null;
            $this->blacklistedSignatureAlgorithms = null;
            return;
        }

        foreach ($algos as $algo) {
            if (!is_string($algo)) {
                throw new InvalidArgumentException('Blacklisted algorithms must be a flat list of algorithm URIs.');
            }
        }
        $algos = array_values($algos);

        $this->blacklistedEncryptionAlgorithms = $algos;
        $this->blacklistedSignatureAlgorithms = $algos;
    }

    public function getInflateSizeLimit(): int
    {
        return self::INFLATE_SIZE_LIMIT;
    }

    public function getClock(): ClockInterface
    {
        return $this->clock;
    }

    /**
     * @return LoggerInterface
     */
    public function getLogger(): LoggerInterface
    {
        return $this->logger;
    }

    /**
     * Generate a random identifier for identifying SAML2 documents.
     */
    public function generateId(): string
    {
        return '_' . bin2hex(openssl_random_pseudo_bytes(30));
    }

    /**
     * @param Element|DOMElement|string $message
     */
    public function debugMessage($message, string $type): void
    {
        if ($message instanceof Element) {
            $document = $message->ownerDocument;
            $message = $document instanceof XMLDocument ? $document->saveXml($message) : null;
        } elseif ($message instanceof DOMElement) {
            $message = $message->ownerDocument?->saveXML($message);
        }

        if (!is_string($message)) {
            throw new InvalidArgumentException("Debug message error: could not convert message to string.");
        }

        $this->logger->debug($message, ['type' => $type]);
    }

    /**
     * @param array<string, mixed> $data
     * @throws BadMethodCallException
     */
    public function getPOSTRedirectURL(string $url, array $data = []): string
    {
        $this->notSupported(__METHOD__);
        return '';
    }

    /** @throws BadMethodCallException */
    public function getTempDir(): string
    {
        $this->notSupported(__METHOD__);
        return '';
    }

    public function writeFile(string $filename, string $data, ?int $mode = null): void
    {
        $this->notSupported(__METHOD__);
    }

    public function notSupported(string $method): void
    {
        throw new BadMethodCallException(sprintf(
            "%s:%s may not be called in the Surfnet\\SamlBundle",
            self::class,
            $method
        ));
    }
}
