<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

/**
 * Recognizes User-Agent strings that claim to be a known signing agent.
 *
 * The patterns are compiled into the service container (see
 * WebBotAuthServiceProvider) so the check on unsigned requests reads no
 * configuration, cache or database: it is a substring scan of one header.
 */
final class ClaimMatcher {

  public const ACTION_OFF = 'off';

  public const ACTION_TAG = 'tag';

  public const ACTION_BLOCK = 'block';

  /**
   * Longest User-Agent examined; anything longer is truncated first.
   */
  private const MAX_USER_AGENT = 1024;

  /**
   * The action for impostors.
   */
  public readonly string $action;

  /**
   * Agents with User-Agent patterns, keyed by known agent ID.
   *
   * @var array<string, array{identifier: string, patterns: list<string>}>
   */
  private readonly array $agents;

  /**
   * One case-insensitive pattern matching any agent's substrings.
   *
   * A single PCRE scan (compiled once per PHP process and cached by PCRE)
   * keeps the common no-match case cheap however many agents are listed.
   */
  private readonly ?string $prefilter;

  /**
   * Constructs the matcher.
   *
   * @param array{action?: string, agents?: array<string, array{identifier: string, patterns: list<string>}>} $claims
   *   The compiled "web_bot_auth.claims" container parameter.
   */
  public function __construct(array $claims) {
    $action = $claims['action'] ?? self::ACTION_OFF;
    $this->action = in_array($action, [self::ACTION_TAG, self::ACTION_BLOCK], TRUE) ? $action : self::ACTION_OFF;
    $this->agents = $claims['agents'] ?? [];
    $quoted = [];
    foreach ($this->agents as $agent) {
      foreach ($agent['patterns'] as $pattern) {
        $quoted[] = preg_quote($pattern, '/');
      }
    }
    $this->prefilter = $quoted === [] ? NULL : '/' . implode('|', $quoted) . '/i';
  }

  /**
   * Whether there is anything to check at all.
   */
  public function isActive(): bool {
    return $this->action !== self::ACTION_OFF && $this->agents !== [];
  }

  /**
   * Returns the known agent a User-Agent claims to be, if any.
   *
   * @return array{0: string, 1: string}|null
   *   The known agent ID and its identifier, or NULL.
   */
  public function match(?string $userAgent): ?array {
    if ($userAgent === NULL || $userAgent === '' || !$this->isActive() || $this->prefilter === NULL) {
      return NULL;
    }
    $userAgent = substr($userAgent, 0, self::MAX_USER_AGENT);
    if (preg_match($this->prefilter, $userAgent) !== 1) {
      return NULL;
    }
    $userAgent = strtolower($userAgent);
    foreach ($this->agents as $id => $agent) {
      foreach ($agent['patterns'] as $pattern) {
        if (str_contains($userAgent, $pattern)) {
          return [(string) $id, $agent['identifier']];
        }
      }
    }
    return NULL;
  }

}
