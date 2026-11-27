<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Cache\Context;

use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\Context\CacheContextInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\web_bot_auth\AgentContextInterface;

/**
 * Varies by the verified agents of the request: "web_bot_auth_agent".
 *
 * Unsigned and unverified requests share one variation, so pages stay
 * cached for people. Pages carrying this context are kept out of the
 * anonymous page cache (see DenyAgentVariedResponse).
 */
final class AgentCacheContext implements CacheContextInterface {

  public function __construct(
    private readonly AgentContextInterface $agentContext,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getLabel(): string {
    return (string) new TranslatableMarkup('Verified Web Bot Auth agent');
  }

  /**
   * {@inheritdoc}
   */
  public function getContext(): string {
    $verification = $this->agentContext->getVerification();
    if (!$verification->isVerified()) {
      return 'none';
    }
    $agents = [];
    foreach ($verification->signatures as $result) {
      if ($result->isVerified()) {
        $agents[(string) $result->agent] = ($agents[(string) $result->agent] ?? FALSE) || $result->domainBound;
      }
    }
    ksort($agents);
    return 'agent:' . substr(hash('sha256', (string) json_encode($agents)), 0, 16);
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheableMetadata(): CacheableMetadata {
    return new CacheableMetadata();
  }

}
