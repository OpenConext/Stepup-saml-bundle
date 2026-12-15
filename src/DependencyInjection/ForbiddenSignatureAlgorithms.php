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


namespace Surfnet\SamlBundle\DependencyInjection;

use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;

/**
 * Reads surfnet_saml.forbidden_signature_algorithms.
 *
 * The lists of all configuration files are combined, so that one file cannot lift a restriction set by another.
 *
 * @internal
 */
final class ForbiddenSignatureAlgorithms
{
    /**
     * @param array<array<string, mixed>> $configs
     * @return list<string>
     */
    public static function fromConfigurations(array $configs): array
    {
        $algorithms = [];
        foreach (array_column($configs, 'forbidden_signature_algorithms') as $list) {
            $list ??= [];
            foreach (is_array($list) ? $list : [$list] as $algorithm) {
                if (!is_string($algorithm) || $algorithm === '') {
                    throw new InvalidConfigurationException(
                        'surfnet_saml.forbidden_signature_algorithms must be a list of signature algorithm URIs'
                    );
                }
                $algorithms[] = $algorithm;
            }
        }

        return array_values(array_unique($algorithms));
    }
}
