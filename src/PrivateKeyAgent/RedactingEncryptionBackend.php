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
use SimpleSAML\XMLSecurity\Backend\EncryptionBackend;
use SimpleSAML\XMLSecurity\Backend\OAEPParametersAware;
use SimpleSAML\XMLSecurity\Exception\UnsupportedAlgorithmException;
use SimpleSAML\XMLSecurity\Key\KeyInterface;
use Throwable;

/**
 * Redacts the failures of an agent decryption backend; see AgentFailure.
 *
 * @internal
 */
final class RedactingEncryptionBackend implements EncryptionBackend, OAEPParametersAware
{
    public function __construct(private EncryptionBackend $backend)
    {
    }

    /**
     * xml-security clones the backend for each key transporter, because it holds the cipher and OAEP parameters.
     */
    public function __clone(): void
    {
        $this->backend = clone $this->backend;
    }

    public function setCipher(string $cipher): void
    {
        $this->backend->setCipher($cipher);
    }

    public function setOAEPParams(?string $digestAlg = null, ?string $mgf = null): void
    {
        if ($this->backend instanceof OAEPParametersAware) {
            $this->backend->setOAEPParams($digestAlg, $mgf);
            return;
        }

        // xml-security checks this on the outer backend, which hides that the inner one ignores the parameters.
        if ($digestAlg !== null || $mgf !== null) {
            throw new UnsupportedAlgorithmException('The agent backend does not support OAEP parameters.');
        }
    }

    public function encrypt(
        #[SensitiveParameter]
        KeyInterface $key,
        #[SensitiveParameter]
        string $plaintext,
    ): string {
        return $this->backend->encrypt($key, $plaintext);
    }

    public function decrypt(
        #[SensitiveParameter]
        KeyInterface $key,
        string $ciphertext,
    ): string {
        try {
            return $this->backend->decrypt($key, $ciphertext);
        } catch (Throwable $failure) {
            throw AgentFailure::redact($failure);
        }
    }
}
