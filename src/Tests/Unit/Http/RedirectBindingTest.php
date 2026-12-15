<?php declare(strict_types=1);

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

namespace Surfnet\SamlBundle\Tests\Http;

use Mockery as m;
use Mockery\Adapter\Phpunit\MockeryPHPUnitIntegration;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use SimpleSAML\SAML2\Compat\ContainerSingleton;
use SimpleSAML\SAML2\Compat\MockContainer;
use Surfnet\SamlBundle\Entity\ServiceProvider;
use Surfnet\SamlBundle\Entity\ServiceProviderRepository;
use Surfnet\SamlBundle\Http\Exception\SignatureValidationFailedException;
use Surfnet\SamlBundle\Http\Exception\UnknownServiceProviderException;
use Surfnet\SamlBundle\Http\Exception\UnsignedRequestException;
use Surfnet\SamlBundle\Http\ReceivedAuthnRequestQueryString;
use Surfnet\SamlBundle\Http\RedirectBinding;
use Surfnet\SamlBundle\Http\RedirectBinding as SamlBundleRedirectBinding;
use Surfnet\SamlBundle\Signing\SignatureVerifier;
use Surfnet\SamlBundle\Tests\Unit\SAML2\AuthnRequestParserTest;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;

class RedirectBindingTest extends TestCase
{
    use MockeryPHPUnitIntegration;

    private const string ENCODED_MESSAGE = 'fZFBb8IwDIXv%2FIoq97RNKKuIaFEFmlRpm6Zt2mG3UMyI1CRd4jL49wtlldgOXO3P7%2FnZi%2BVRt9EBnFfWFITFKVmWk4WXuu1E1ePevMBXDx6jwBkvhkZBemeElV55YaQGL7ARr9Xjg%2BBxKjpn0Ta2JdE6zCkjcZDeI3ZeJIk%2BUQ%2FuoBqggTyoLbgYjlJ3LZArk9se0geNsy6J6nVBpNzxKZvfUZbnU8oZm9IszyTdAWNZxrjc5JxE72PKoBDmvO%2BhNh6lwVBK04wyTtPZWzoXnInZ%2FINE1Wizssb3GtzrZfPabOFYkKBSITq16REuhDKf%2F5FyOKYY7Fw5XsF3Y%2Bi4sTo5B%2BOL5Jr8%2FcFTyF6vn22rmlN0b52WePs054ra0t2ACnTSeAUGw6pta79XDiRCQdD1QJLyYvn30%2BXkBw%3D%3D';
    private const string RAW_MESSAGE = <<<MESSAGE
<?xml version="1.0"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="%s" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="aaf23196-1773-2113-474a-fe114412ab72" Version="2.0" IssueInstant="2004-12-05T09:21:59Z" AssertionConsumerServiceIndex="0" AttributeConsumingServiceIndex="0"><saml:Issuer>https://sp.example.com/SAML2</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient" AllowCreate="true"/></samlp:AuthnRequest>

MESSAGE;
    private const string RAW_MESSAGE_NO_DESTINATION = <<<MESSAGE
<?xml version="1.0"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="aaf23196-1773-2113-474a-fe114412ab72" Version="2.0" IssueInstant="2004-12-05T09:21:59Z" AssertionConsumerServiceIndex="0" AttributeConsumingServiceIndex="0"><saml:Issuer>https://sp.example.com/SAML2</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient" AllowCreate="true"/></samlp:AuthnRequest>

MESSAGE;

    private SamlBundleRedirectBinding $redirectBinding;

    private m\MockInterface|ServiceProviderRepository $entityRepository;

    public static function invalidRequests(): iterable
    {
        foreach (AuthnRequestParserTest::invalidRequests() as $name => [$xml]) {
            yield $name . ' unsigned' => [$xml, false];
            yield $name . ' signed' => [$xml, true];
        }
    }

    #[Test]
    #[DataProvider('invalidRequests')]
    public function invalid_authn_request_xml_is_an_http_bad_request(string $xml, bool $signed): void
    {
        $query = ['SAMLRequest' => base64_encode(gzdeflate($xml))];
        $verifier = m::mock(SignatureVerifier::class);
        if ($signed) {
            $query['SigAlg'] = 'signature-algorithm';
            $query['Signature'] = base64_encode('signature');
            $verifier->shouldReceive('verifySignatureAlgorithmSupported')->once()->andReturn(true);
        }
        $binding = new RedirectBinding($verifier, $this->entityRepository);
        $request = Request::create('https://idp.example.org/sso?' . http_build_query($query));
        $this->expectException(BadRequestHttpException::class);
        if ($signed) {
            $binding->receiveSignedAuthnRequestFrom($request);
        } else {
            $binding->receiveUnsignedAuthnRequestFrom($request);
        }
    }

    public static function invalidTransportQueries(): iterable
    {
        $payloads = [
            'invalid base64' => 'SAMLRequest=' . urlencode('!invalid!'),
            'not deflated' => 'SAMLRequest=' . urlencode(base64_encode('plain XML instead of deflate')),
            'duplicate parameter' => 'SAMLRequest=first&SAMLRequest=second',
            'missing parameter' => 'unrelated=value',
            'invalid query pair' => 'SAMLRequest',
        ];
        foreach ($payloads as $name => $query) {
            yield $name . ' unsigned' => [$query, false];
            yield $name . ' signed' => [$query, true];
        }
    }

    #[Test]
    #[DataProvider('invalidTransportQueries')]
    public function transport_errors_are_http_bad_requests(string $query, bool $signed): void
    {
        $verifier = m::mock(SignatureVerifier::class);
        if ($signed) {
            $query .= '&' . http_build_query(['SigAlg' => 'signature-algorithm', 'Signature' => base64_encode('signature')]);
            $verifier->shouldReceive('verifySignatureAlgorithmSupported')->andReturn(true);
        }
        $binding = new RedirectBinding($verifier, $this->entityRepository);
        $request = Request::create('https://idp.example.org/sso?' . $query);

        $this->expectException(BadRequestHttpException::class);
        if ($signed) {
            $binding->receiveSignedAuthnRequestFrom($request);
        } else {
            $binding->receiveUnsignedAuthnRequestFrom($request);
        }
    }

    public function setUp(): void
    {
        $this->entityRepository = m::mock(ServiceProviderRepository::class);
        $this->redirectBinding = new RedirectBinding(
            m::mock(SignatureVerifier::class),
            $this->entityRepository
        );
        ContainerSingleton::setContainer(new MockContainer());
    }

    #[Test]
    #[DataProvider('nonGetMethodProvider')]
    #[Group('http')]
    public function a_signed_authn_request_cannot_be_received_from_a_request_that_is_not_a_get_request(string $nonGetMethod): void
    {
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage(sprintf('expected a GET method, got %s', $nonGetMethod));


        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $dummyEntityRepository  = m::mock(ServiceProviderRepository::class);
        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $dummyEntityRepository);

        $request = new Request();
        $request->setMethod($nonGetMethod);

        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }

    #[Test]
    #[Group('http')]
    public function a_signed_authn_request_cannot_be_received_from_a_request_that_has_no_signed_saml_request(): void
    {
        $this->expectException(UnsignedRequestException::class);
        $this->expectExceptionMessage('The SAMLRequest is expected to be signed but it was not');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $dummyEntityRepository  = m::mock(ServiceProviderRepository::class);

        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . self::ENCODED_MESSAGE;
        $request = Request::create($requestUri);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $dummyEntityRepository);
        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }

    #[Test]
    #[Group('http')]
    public function a_signed_authn_request_cannot_be_received_if_the_service_provider_in_the_authn_request_is_unknown(): void
    {
        $this->expectException(UnknownServiceProviderException::class);
        $this->expectExceptionMessage('AuthnRequest received from ServiceProvider with an unknown EntityId');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $mockEntityRepository   = m::mock(ServiceProviderRepository::class);
        $encodedMessage = urlencode(base64_encode(gzdeflate(sprintf(self::RAW_MESSAGE, 'https://my-service-provider.example'))));
        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . $encodedMessage
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';

        $request = Request::create($requestUri);

        $mockEntityRepository
            ->shouldReceive('hasServiceProvider')
            ->once()
            ->andReturn(false);

        $dummySignatureVerifier
            ->shouldReceive('verifySignatureAlgorithmSupported')
            ->once()
            ->andReturn(true);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $mockEntityRepository);
        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }

    /**
     * Signed AuthNRequests destination MUST match the request URI
     */
    #[Test]
    #[Group('http')]
    public function a_signed_authn_requests_destination_must_match_request_uri(): void
    {
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessageMatches('/Actual Destination ".*" does not start with the AuthnRequest Destination ".*"/');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $mockEntityRepository   = m::mock(ServiceProviderRepository::class);
        $encodedMessage = urlencode(base64_encode(gzdeflate(sprintf(self::RAW_MESSAGE, 'https://my-service-provider.example:200'))));
        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . $encodedMessage
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';

        $request = Request::create($requestUri);

        $dummySignatureVerifier
            ->shouldReceive('verifySignatureAlgorithmSupported')
            ->once()
            ->andReturn(true);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $mockEntityRepository);
        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }

    /**
     * Signed AuthNRequests destination have a destination
     */
    #[Test]
    #[Group('http')]
    public function a_signed_authn_requests_must_carry_a_destination(): void
    {
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage('A signed AuthnRequest must have the Destination attribute');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $mockEntityRepository   = m::mock(ServiceProviderRepository::class);
        $encodedMessage = urlencode(base64_encode(gzdeflate(self::RAW_MESSAGE_NO_DESTINATION)));
        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . $encodedMessage
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';

        $request = Request::create($requestUri);

        $dummySignatureVerifier
            ->shouldReceive('verifySignatureAlgorithmSupported')
            ->once()
            ->andReturn(true);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $mockEntityRepository);
        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }

    #[Test]
    #[Group('http')]
    public function a_signed_authn_request_cannot_be_received_if_the_signature_is_invalid(): void
    {
        $this->expectException(SignatureValidationFailedException::class);
        $this->expectExceptionMessage('Validation of the signature in the AuthnRequest failed');

        $mockSignatureVerifier = m::mock(SignatureVerifier::class);
        $mockEntityRepository  = m::mock(ServiceProviderRepository::class);

        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . self::ENCODED_MESSAGE
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';
        ;
        $request = Request::create($requestUri);

        $mockEntityRepository
            ->shouldReceive('hasServiceProvider')
            ->once()
            ->andReturn(true);
        $mockEntityRepository
            ->shouldReceive('getServiceProvider')
            ->once()
            ->andReturn(new ServiceProvider([]));

        $mockSignatureVerifier
            ->shouldReceive('verifySignatureAlgorithmSupported')
            ->once()
            ->andReturn(true);

        $mockSignatureVerifier
            ->shouldReceive('verifyIsSignedBy')
            ->once()
            ->andReturn(false);

        $redirectBinding = new RedirectBinding($mockSignatureVerifier, $mockEntityRepository);
        $redirectBinding->receiveSignedAuthnRequestFrom($request);
    }
    #[Test]
    #[DataProvider('nonGetMethodProvider')]
    #[Group('http')]
    public function a_unsigned_authn_request_cannot_be_received_from_a_request_that_is_not_a_get_request(string $nonGetMethod): void
    {
        $this->expectException(BadRequestHttpException::class);
        $this->expectExceptionMessage(sprintf('expected a GET method, got %s', $nonGetMethod));

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $dummyEntityRepository  = m::mock(ServiceProviderRepository::class);
        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $dummyEntityRepository);

        $request = new Request();
        $request->setMethod($nonGetMethod);

        $redirectBinding->receiveUnsignedAuthnRequestFrom($request);
    }

    #[Test]
    #[Group('http')]
    public function a_unsigned_authn_request_cannot_be_received_if_the_service_provider_in_the_authn_request_is_unknown(): void
    {
        $this->expectException(UnknownServiceProviderException::class);
        $this->expectExceptionMessage('AuthnRequest received from ServiceProvider with an unknown EntityId');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $dummyEntityRepository  = m::mock(ServiceProviderRepository::class);

        $encodedMessage = urlencode(base64_encode(gzdeflate(self::RAW_MESSAGE_NO_DESTINATION)));

        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . $encodedMessage
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';
        ;
        $request = Request::create($requestUri);

        $dummyEntityRepository
            ->shouldReceive('hasServiceProvider')
            ->once()
            ->andReturn(false);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $dummyEntityRepository);
        $redirectBinding->receiveUnsignedAuthnRequestFrom($request);
    }

    #[Test]
    #[Group('http')]
    public function a_unsigned_authn_request_cannot_be_received_if_the_service_provider_in_the_authn_request_is_unknown_with_destination(): void
    {
        $this->expectException(UnknownServiceProviderException::class);
        $this->expectExceptionMessage('AuthnRequest received from ServiceProvider with an unknown EntityId');

        $dummySignatureVerifier = m::mock(SignatureVerifier::class);
        $dummyEntityRepository  = m::mock(ServiceProviderRepository::class);

        $encodedMessage = urlencode(base64_encode(gzdeflate(sprintf(self::RAW_MESSAGE, 'https://my-service-provider.example'))));

        $requestUri = 'https://my-service-provider.example?'
            . ReceivedAuthnRequestQueryString::PARAMETER_REQUEST . '=' . $encodedMessage
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE . '=' . urlencode(base64_encode('signature'))
            . '&' . ReceivedAuthnRequestQueryString::PARAMETER_SIGNATURE_ALGORITHM . '=signature-algorithm';
        ;
        $request = Request::create($requestUri);

        $dummyEntityRepository
            ->shouldReceive('hasServiceProvider')
            ->once()
            ->andReturn(false);

        $redirectBinding = new RedirectBinding($dummySignatureVerifier, $dummyEntityRepository);
        $redirectBinding->receiveUnsignedAuthnRequestFrom($request);
    }

    public static function nonGetMethodProvider(): array
    {
        return [
            [Request::METHOD_POST],
            [Request::METHOD_PATCH],
            [Request::METHOD_HEAD],
            [Request::METHOD_PUT],
            [Request::METHOD_PURGE],
            [Request::METHOD_CONNECT],
            [Request::METHOD_OPTIONS],
            [Request::METHOD_TRACE],
        ];
    }
}
