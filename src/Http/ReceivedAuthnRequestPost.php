<?php

/**
 * Copyright 2017 SURFnet B.V.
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

namespace Surfnet\SamlBundle\Http;

use Exception;
use SimpleSAML\XMLSecurity\Key\PublicKey;
use Surfnet\SamlBundle\Exception\LogicException;
use Surfnet\SamlBundle\Http\Exception\InvalidRequestException;
use Surfnet\SamlBundle\SAML2\ReceivedAuthnRequest;

final class ReceivedAuthnRequestPost implements SignatureVerifiable
{
    public const string PARAMETER_REQUEST = 'SAMLRequest';
    public const string PARAMETER_RELAY_STATE = 'RelayState';

    private ?string $relayState = null;

    private ?ReceivedAuthnRequest $receivedRequest = null;

    private ?ReceivedAuthnRequest $verifiedRequest = null;

    private function __construct(private readonly string $samlRequest)
    {
    }

    public static function parse(array $parameters): self
    {
        $samlRequest = $parameters[self::PARAMETER_REQUEST] ?? null;
        if (!is_string($samlRequest) || $samlRequest === '' || base64_decode($samlRequest, true) === false) {
            throw new InvalidRequestException('Failed decoding SAML request, did not receive a valid base64 string');
        }

        $parsed = new self($samlRequest);

        if (isset($parameters[self::PARAMETER_RELAY_STATE])) {
            $parsed->relayState = $parameters[self::PARAMETER_RELAY_STATE];
        }

        $decoded = $parsed->getDecodedSamlRequest();
        $request = ReceivedAuthnRequest::from($decoded);

        $parsed->receivedRequest = $request;

        // Return AuthnRequest
        return $parsed;
    }

    public function hasRelayState(): bool
    {
        return $this->relayState !== null;
    }

    public function getDecodedSamlRequest(): string
    {
        return base64_decode($this->samlRequest);
    }

    public function getSamlRequest(): string
    {
        return $this->samlRequest;
    }

    public function getRelayState(): ?string
    {
        return $this->relayState;
    }

    /**
     * @throws Exception when the signature is invalid
     */
    public function verify(PublicKey $key): bool
    {
        $verified = $this->receivedRequest?->verifiedWith($key);
        if ($verified === null) {
            return false;
        }

        $this->verifiedRequest = $verified;

        return true;
    }

    /**
     * After a successful verify(), this is the request as covered by the signature.
     */
    public function getAuthnRequest(): ReceivedAuthnRequest
    {
        return $this->verifiedRequest ?? $this->receivedRequest
            ?? throw new LogicException('The AuthnRequest has not been parsed');
    }
}
