<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\web_bot_auth\Verification\RequestVerification;
use Symfony\Component\HttpFoundation\Request;

/**
 * The verification result of the current request, for other modules.
 *
 * Anything that changes output based on this must add the
 * "web_bot_auth_agent" cache context, or the result will leak into cached
 * pages (see the README section on caching).
 */
interface AgentContextInterface {

  /**
   * The request attribute the middleware stores the result in.
   */
  public const ATTRIBUTE = '_web_bot_auth';

  /**
   * The cache context that varies by verified agent.
   */
  public const CACHE_CONTEXT = 'web_bot_auth_agent';

  /**
   * Returns the verification of a request (the main request by default).
   *
   * Verifies lazily, and only once, when the middleware has not run.
   */
  public function getVerification(?Request $request = NULL): RequestVerification;

  /**
   * Whether the request carries at least one verified signature.
   */
  public function isVerified(?Request $request = NULL): bool;

  /**
   * Whether the request verified as a known agent.
   *
   * @param string|null $knownAgentId
   *   A known agent configuration ID, or NULL for any known agent.
   * @param \Symfony\Component\HttpFoundation\Request|null $request
   *   The request, or NULL for the main request.
   */
  public function isKnownAgent(?string $knownAgentId = NULL, ?Request $request = NULL): bool;

}
