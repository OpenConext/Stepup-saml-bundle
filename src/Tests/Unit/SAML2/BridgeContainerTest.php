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

namespace Surfnet\SamlBundle\Tests\Unit\SAML2;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SimpleSAML\XMLSecurity\Alg\Encryption\EncryptionAlgorithmFactory;
use SimpleSAML\XMLSecurity\Alg\KeyTransport\KeyTransportAlgorithmFactory;
use SimpleSAML\XMLSecurity\Alg\Signature\SignatureAlgorithmFactory;
use SimpleSAML\XMLSecurity\Constants as C;
use Surfnet\SamlBundle\Exception\InvalidArgumentException;
use Surfnet\SamlBundle\SAML2\BridgeContainer;
use Symfony\Component\Clock\MockClock;

class BridgeContainerTest extends TestCase
{
    #[Test]
    public function the_default_blacklists_are_flat_lists_of_the_factory_defaults(): void
    {
        $container = $this->container();

        self::assertEqualsCanonicalizing(
            SignatureAlgorithmFactory::DEFAULT_BLACKLIST,
            $container->getBlacklistedSignatureAlgorithms(),
        );
        self::assertEqualsCanonicalizing(
            [...EncryptionAlgorithmFactory::DEFAULT_BLACKLIST, ...KeyTransportAlgorithmFactory::DEFAULT_BLACKLIST],
            $container->getBlacklistedEncryptionAlgorithms(),
        );
    }

    #[Test]
    public function a_configured_blacklist_applies_to_signatures_and_encryption(): void
    {
        $container = $this->container();
        $container->setBlacklistedAlgorithms(['k' => C::SIG_RSA_SHA256, C::KEY_TRANSPORT_RSA_1_5]);

        $expected = [C::SIG_RSA_SHA256, C::KEY_TRANSPORT_RSA_1_5];
        self::assertSame($expected, $container->getBlacklistedSignatureAlgorithms());
        self::assertSame($expected, $container->getBlacklistedEncryptionAlgorithms());
    }

    #[Test]
    public function a_null_blacklist_falls_back_to_the_factory_defaults_for_both(): void
    {
        $container = $this->container();
        $container->setBlacklistedAlgorithms(null);

        self::assertNull($container->getBlacklistedSignatureAlgorithms());
        self::assertNull($container->getBlacklistedEncryptionAlgorithms());
    }

    #[Test]
    public function a_nested_blacklist_is_rejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->container()->setBlacklistedAlgorithms([SignatureAlgorithmFactory::DEFAULT_BLACKLIST]);
    }

    #[Test]
    public function the_inflate_size_limit_is_exposed_to_saml2(): void
    {
        self::assertSame(BridgeContainer::INFLATE_SIZE_LIMIT, $this->container()->getInflateSizeLimit());
    }

    private function container(): BridgeContainer
    {
        return new BridgeContainer(new NullLogger(), new MockClock());
    }
}
