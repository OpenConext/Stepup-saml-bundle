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

use SensitiveParameter;
use SimpleSAML\XMLSecurity\Backend\SignatureBackend;
use SimpleSAML\XMLSecurity\Key\KeyInterface;
use Throwable;

/**
 * Redacts the failures of an agent signature backend; see AgentFailure.
 *
 * @internal
 */
final class RedactingSignatureBackend implements SignatureBackend
{
    public function __construct(private SignatureBackend $backend)
    {
    }

    /**
     * xml-security clones the backend for each signer, because it holds the digest of the pending signature.
     */
    public function __clone(): void
    {
        $this->backend = clone $this->backend;
    }

    public function setDigestAlg(string $digest): void
    {
        $this->backend->setDigestAlg($digest);
    }

    public function sign(
        #[SensitiveParameter]
        KeyInterface $key,
        #[SensitiveParameter]
        string $plaintext,
    ): string {
        try {
            return $this->backend->sign($key, $plaintext);
        } catch (Throwable $failure) {
            throw AgentFailure::redact($failure);
        }
    }

    public function verify(
        #[SensitiveParameter]
        KeyInterface $key,
        string $plaintext,
        string $signature,
    ): bool {
        return $this->backend->verify($key, $plaintext, $signature);
    }
}
