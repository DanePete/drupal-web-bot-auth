<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Access;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Routing\Access\AccessInterface;
use Drupal\web_bot_auth\AgentContextInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Route;

/**
 * Route requirement "_web_bot_auth_agent".
 *
 * Values:
 * - "TRUE" or "known": any known agent (allowed on the known agents list).
 * - A comma-separated list of known agent IDs: only those.
 * - "any": any verified agent, including ones anyone can create by
 *   publishing keys on a domain they control. That identifies the agent;
 *   it does not make it trustworthy (draft section 4.1).
 *
 * Combine with other requirements as usual; on its own it allows only
 * verified agents, never people. The protocol's minimum signature does not
 * cover the method or path, so a captured signature can be replayed to any
 * route until it expires: require "@method" and "@path" in the settings,
 * and nonces, wherever this grants something.
 */
final class VerifiedAgentAccessCheck implements AccessInterface {

  public function __construct(
    private readonly AgentContextInterface $agentContext,
  ) {}

  /**
   * Checks access for the current request.
   */
  public function access(Route $route, Request $request): AccessResultInterface {
    $requirement = trim((string) $route->getRequirement('_web_bot_auth_agent'));
    $verification = $this->agentContext->getVerification($request);
    $keyword = strtolower($requirement);
    if ($keyword === 'any') {
      $allowed = $verification->isVerified();
    }
    elseif ($keyword === 'true' || $keyword === 'known') {
      $allowed = $verification->verifiedKnownAgents() !== [];
    }
    else {
      $ids = array_filter(array_map('trim', explode(',', $requirement)));
      $allowed = array_intersect($ids, $verification->verifiedKnownAgents()) !== [];
    }
    return AccessResult::allowedIf($allowed)
      ->addCacheContexts([AgentContextInterface::CACHE_CONTEXT])
      ->addCacheTags(['config:web_bot_auth_agent_list']);
  }

}
