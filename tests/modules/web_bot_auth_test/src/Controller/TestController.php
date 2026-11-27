<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth_test\Controller;

use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\PageCache\ResponsePolicy\KillSwitch;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

/**
 * Pages for functional tests.
 */
final class TestController extends ControllerBase {

  public function __construct(
    protected AgentContextInterface $agentContext,
    protected FloodInterface $flood,
    protected KillSwitch $killSwitch,
    protected ClaimMatcher $claims,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    return new static(
      $container->get(AgentContextInterface::class),
      $container->get('flood'),
      $container->get('page_cache_kill_switch'),
      $container->get(ClaimMatcher::class),
    );
  }

  /**
   * A page that varies by verified agent, with the right cache context.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function agent(): array {
    $agents = $this->agentContext->getVerification()->verifiedAgents();
    return [
      '#markup' => 'Verified agents: ' . ($agents === [] ? 'none' : implode(', ', $agents)),
      '#cache' => ['contexts' => [AgentContextInterface::CACHE_CONTEXT]],
    ];
  }

  /**
   * A page that does not vary.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function plain(): array {
    return ['#markup' => 'Plain page'];
  }

  /**
   * Reports and registers one hit of a flood event, like a rate limiter.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function flood(): array {
    // The anonymous page cache ignores max-age, so it must be told.
    $this->killSwitch->trigger();
    $allowed = $this->flood->isAllowed('web_bot_auth_test.event', 1, 3600, 'shared');
    $this->flood->register('web_bot_auth_test.event', 3600, 'shared');
    return [
      '#markup' => $allowed ? 'Flood allowed' : 'Flood blocked',
      '#cache' => ['max-age' => 0],
    ];
  }

  /**
   * Shows whether the compiled impostor check is active.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function claims(): array {
    $this->killSwitch->trigger();
    return [
      '#markup' => 'Claims action: ' . $this->claims->action . '; match: ' . ($this->claims->match('ExampleAgent/1.0')[0] ?? 'none'),
      '#cache' => ['max-age' => 0],
    ];
  }

  /**
   * Shows what Drupal saw of the request: its peer, scheme, host and result.
   *
   * Tests stand in for a reverse proxy, and need the address the web server
   * sees them connect from to list it as one.
   */
  public function peer(Request $request): JsonResponse {
    $this->killSwitch->trigger();
    $verification = $this->agentContext->getVerification();
    return new JsonResponse([
      'remote_address' => $request->server->get('REMOTE_ADDR'),
      'scheme' => $request->getScheme(),
      'host' => $request->getHttpHost(),
      'reason' => $verification->reason()->value,
      'verified' => $verification->verifiedAgents(),
    ], 200, ['Cache-Control' => 'private, no-store']);
  }

}
