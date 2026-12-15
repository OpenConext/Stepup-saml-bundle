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

namespace Surfnet\SamlBundle\Tests\Unit\PrivateKeyAgent;

use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\XMLSecurity\Backend\EncryptionBackend;
use SimpleSAML\XMLSecurity\Backend\SignatureBackend;
use SimpleSAML\XMLSecurity\Exception\AgentUnavailableException;
use SimpleSAML\XMLSecurity\Exception\InvalidArgumentException;
use SimpleSAML\XMLSecurity\Exception\InvalidRequestException;
use SimpleSAML\XMLSecurity\Exception\MissingTokenException;
use SimpleSAML\XMLSecurity\Exception\PrivateKeyAgentExceptionInterface;
use SimpleSAML\XMLSecurity\Exception\UnsupportedAlgorithmException;
use SimpleSAML\XMLSecurity\Key\X509Certificate;
use Surfnet\SamlBundle\Exception\PrivateKeyAgentException;
use Surfnet\SamlBundle\PrivateKeyAgent\AgentFailure;
use Surfnet\SamlBundle\PrivateKeyAgent\RedactingEncryptionBackend;
use Surfnet\SamlBundle\PrivateKeyAgent\RedactingSignatureBackend;
use Throwable;

class AgentFailureTest extends TestCase
{
    private const string SECRET = 'secret-token';

    /**
     * @return iterable<string, array{Throwable, class-string<Throwable>, string}>
     */
    public static function failures(): iterable
    {
        $secret = new RuntimeException('Authorization: Bearer ' . self::SECRET);

        yield 'agent exception keeps its class and message' => [
            new AgentUnavailableException('Agent temporarily unavailable (HTTP 503).', 0, $secret),
            AgentUnavailableException::class,
            'Agent temporarily unavailable (HTTP 503).',
        ];
        yield 'HTTP 400 keeps the class that selects the next rollover key' => [
            new InvalidRequestException('Agent rejected the request (HTTP 400).', 0, $secret),
            InvalidRequestException::class,
            'Agent rejected the request (HTTP 400).',
        ];
        yield 'malformed token becomes an agent exception' => [
            new InvalidArgumentException('Invalid bearer token supplied by TokenProvider.', 0, $secret),
            PrivateKeyAgentException::class,
            'Invalid bearer token supplied by TokenProvider.',
        ];
        yield 'unknown exception loses its message' => [
            $secret,
            PrivateKeyAgentException::class,
            'The private key agent operation failed with an unexpected RuntimeException',
        ];
        yield 'application subclass of an agent exception loses its message' => [
            new class (self::SECRET) extends MissingTokenException {
            },
            PrivateKeyAgentException::class,
            'The private key agent operation failed with an unexpected ' . MissingTokenException::class . '@anonymous',
        ];
    }

    /**
     * @param class-string<Throwable> $class
     */
    #[Test]
    #[DataProvider('failures')]
    public function both_backends_replace_the_failure_without_its_cause(Throwable $failure, string $class, string $message): void
    {
        $signatureBackend = self::createStub(SignatureBackend::class);
        $signatureBackend->method('sign')->willThrowException($failure);
        $encryptionBackend = self::createStub(EncryptionBackend::class);
        $encryptionBackend->method('decrypt')->willThrowException($failure);
        $certificate = X509Certificate::fromFile(__DIR__ . '/../../../Resources/keys/development_publickey.cer');

        $operations = [
            static fn (): string => (new RedactingSignatureBackend($signatureBackend))->sign($certificate, 'data'),
            static fn (): string => (new RedactingEncryptionBackend($encryptionBackend))->decrypt($certificate, 'data'),
        ];
        foreach ($operations as $operation) {
            try {
                $operation();
                self::fail('The failure must be rethrown.');
            } catch (PrivateKeyAgentExceptionInterface $redacted) {
                self::assertSame($class, $redacted::class);
                self::assertSame($message, $redacted->getMessage());
                self::assertNotSame($failure, $redacted);
                self::assertNull($redacted->getPrevious());
                self::assertStringNotContainsString(self::SECRET, (string) $redacted);
            }
        }
    }

    #[Test]
    public function the_stack_trace_does_not_contain_the_frames_of_the_original_failure(): void
    {
        $fail = static fn (string $token): Throwable => new LogicException('failed for ' . $token);

        $redacted = AgentFailure::redact($fail(self::SECRET));

        self::assertStringNotContainsString(self::SECRET, print_r($redacted->getTrace(), true));
        self::assertSame(__FILE__, $redacted->getTrace()[0]['file']);
    }

    #[Test]
    public function oaep_parameters_fail_closed_when_the_agent_backend_would_ignore_them(): void
    {
        $backend = new RedactingEncryptionBackend(self::createStub(EncryptionBackend::class));
        $backend->setOAEPParams();

        $this->expectException(UnsupportedAlgorithmException::class);

        $backend->setOAEPParams('http://www.w3.org/2001/04/xmlenc#sha256');
    }

    #[Test]
    public function a_cloned_backend_does_not_share_its_digest(): void
    {
        $inner = new class implements SignatureBackend {
            public string $digest = '';

            public function setDigestAlg(string $digest): void
            {
                $this->digest = $digest;
            }

            public function sign($key, string $plaintext): string
            {
                return $this->digest;
            }

            public function verify($key, string $plaintext, string $signature): bool
            {
                return false;
            }
        };
        $certificate = X509Certificate::fromFile(__DIR__ . '/../../../Resources/keys/development_publickey.cer');
        $first = new RedactingSignatureBackend($inner);
        $first->setDigestAlg('sha256');
        $second = clone $first;
        $second->setDigestAlg('sha512');

        self::assertSame('sha256', $first->sign($certificate, 'data'));
        self::assertSame('sha512', $second->sign($certificate, 'data'));
    }
}
