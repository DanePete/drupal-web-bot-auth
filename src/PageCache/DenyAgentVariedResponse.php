<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\PageCache;

use Drupal\Core\Cache\CacheableResponseInterface;
use Drupal\Core\PageCache\ResponsePolicyInterface;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Keeps agent-specific pages out of the anonymous page cache.
 *
 * The internal page cache keys on the URL alone and ignores cache contexts,
 * so a page that varies by verified agent would be served to whoever asks
 * next. Such pages carry the "web_bot_auth_agent" cache context and are
 * never stored; neither is any response to a verified request.
 */
final class DenyAgentVariedResponse implements ResponsePolicyInterface {

  /**
   * {@inheritdoc}
   */
  public function check(Response $response, Request $request): ?string {
    $verification = $request->attributes->get(AgentContextInterface::ATTRIBUTE);
    if ($verification instanceof RequestVerification && $verification->isVerified()) {
      return self::DENY;
    }
    if ($response instanceof CacheableResponseInterface && in_array(AgentContextInterface::CACHE_CONTEXT, $response->getCacheableMetadata()->getCacheContexts(), TRUE)) {
      return self::DENY;
    }
    return NULL;
  }

}
