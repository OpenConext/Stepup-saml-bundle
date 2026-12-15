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

namespace Surfnet\SamlBundle\Exception;

use SimpleSAML\SAML2\Response\Exception\InvalidSignatureException;

/**
 * A received Response or Assertion is signed with an unsupported, blacklisted or forbidden algorithm.
 */
final class UnsupportedSignatureAlgorithmException extends InvalidSignatureException implements Exception
{
    public function __construct(private readonly string $algorithm)
    {
        parent::__construct(sprintf('Signatures made with "%s" are not accepted', $algorithm));
    }

    public function getAlgorithm(): string
    {
        return $this->algorithm;
    }
}
