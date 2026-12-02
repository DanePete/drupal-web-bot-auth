<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\Component\Utility\NestedArray;
use Drupal\Core\Config\BootstrapConfigStorageFactory;
use Drupal\Core\Config\StorageInterface;
use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Drupal\web_bot_auth\Verification\ClaimMatcher;

/**
 * Compiles the impostor check into the container.
 *
 * The User-Agent check is the one part of this module that looks at every
 * request, signed or not. Compiling its patterns into a container parameter
 * means that check reads no configuration, cache or database at run time;
 * ConfigSubscriber rebuilds the container when the patterns change, as core's
 * language module does for its own container-compiled configuration.
 */
final class WebBotAuthServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    try {
      $claims = self::compileClaims(BootstrapConfigStorageFactory::get());
    }
    catch (\Exception) {
      // No usable configuration storage yet (early in the installer).
      $claims = ['action' => ClaimMatcher::ACTION_OFF, 'agents' => []];
    }
    $container->setParameter('web_bot_auth.claims', $claims);
  }

  /**
   * Compiles the impostor check from configuration.
   *
   * Overrides from settings.php ($config) are applied too, so the compiled
   * value matches what the configuration factory would return.
   *
   * @return array{action: string, agents: array<string, array{identifier: string, patterns: list<string>}>}
   *   The "web_bot_auth.claims" container parameter.
   */
  public static function compileClaims(StorageInterface $storage): array {
    $settings = self::withOverrides('web_bot_auth.settings', $storage->read('web_bot_auth.settings') ?: []);
    $action = $settings['policy']['unsigned_claims'] ?? ClaimMatcher::ACTION_OFF;
    // With verification switched off nothing is ever verified, so nobody
    // could be told from an impostor: the check would turn away every
    // request of the agents it is there to protect.
    $checked = in_array($action, [ClaimMatcher::ACTION_TAG, ClaimMatcher::ACTION_BLOCK], TRUE);
    if (!$checked || ($settings['enabled'] ?? TRUE) !== TRUE) {
      return ['action' => ClaimMatcher::ACTION_OFF, 'agents' => []];
    }
    $agents = [];
    foreach ($storage->listAll('web_bot_auth.agent.') as $name) {
      $agent = self::withOverrides($name, $storage->read($name) ?: []);
      $patterns = array_values(array_filter(array_map(
        static fn (mixed $pattern): string => is_string($pattern) ? strtolower(trim($pattern)) : '',
        (array) ($agent['user_agent_patterns'] ?? []),
      )));
      if (empty($agent['status']) || ($agent['trust'] ?? '') !== 'allow' || $patterns === [] || !is_string($agent['identifier'] ?? NULL) || !is_string($agent['id'] ?? NULL)) {
        continue;
      }
      $agents[$agent['id']] = ['identifier' => $agent['identifier'], 'patterns' => $patterns];
    }
    ksort($agents);
    return ['action' => $action, 'agents' => $agents];
  }

  /**
   * Applies settings.php configuration overrides to raw configuration.
   *
   * @param string $name
   *   The configuration name.
   * @param array<mixed> $data
   *   The stored configuration.
   *
   * @return array<mixed>
   *   The configuration with overrides applied.
   */
  private static function withOverrides(string $name, array $data): array {
    $overrides = $GLOBALS['config'][$name] ?? NULL;
    return is_array($overrides) ? NestedArray::mergeDeep($data, $overrides) : $data;
  }

}
