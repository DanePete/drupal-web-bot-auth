<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\StackMiddleware;

use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\EventSubscriber\TerminateSubscriber;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Verifies Web Bot Auth signatures before the page cache sees the request.
 *
 * The fast path matters more than anything else here: every request passes
 * through. A request without a Signature-Input field costs one header lookup,
 * plus a substring scan of User-Agent when an impostor check is configured;
 * no configuration, cache, database or other service is touched. The
 * verifier and policy are service closures, so they are not even
 * constructed. A Signature field on its own is not an RFC 9421 signature
 * (ActivityPub servers send draft-cavage "Signature" headers), so it does
 * not trigger verification.
 */
final class WebBotAuthMiddleware implements HttpKernelInterface {

  /**
   * Constructs the middleware.
   *
   * @param \Closure $httpKernel
   *   Returns the decorated kernel.
   * @param \Drupal\web_bot_auth\Verification\ClaimMatcher $claims
   *   The compiled impostor check.
   * @param \Closure $verifier
   *   Returns the request verifier.
   * @param \Closure $policy
   *   Returns the request policy.
   * @param \Closure|null $recorder
   *   Returns the terminate subscriber, which counts requests.
   */
  public function __construct(
    private readonly \Closure $httpKernel,
    private readonly ClaimMatcher $claims,
    private readonly \Closure $verifier,
    private readonly \Closure $policy,
    private readonly ?\Closure $recorder = NULL,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = TRUE): Response {
    if ($type === self::MAIN_REQUEST) {
      $verification = NULL;
      if ($request->headers->has('signature-input')) {
        /** @var \Drupal\web_bot_auth\Verification\RequestVerifierInterface $verifier */
        $verifier = ($this->verifier)();
        $verification = $verifier->verify($request);
      }
      elseif ($this->claims->isActive() && ($claim = $this->claims->match($request->headers->get('User-Agent'))) !== NULL) {
        $verification = RequestVerification::unsigned()->withImpostor($claim[0]);
      }
      if ($verification !== NULL) {
        $request->attributes->set(AgentContextInterface::ATTRIBUTE, $verification);
      }
      if ($verification !== NULL && ($verification->isSigned() || $verification->impostorOf !== NULL)) {
        /** @var \Drupal\web_bot_auth\RequestPolicy $policy */
        $policy = ($this->policy)();
        $response = $policy->apply($request, $verification);
        if ($response !== NULL) {
          $this->countUnhandled($request);
          return $response;
        }
      }
    }
    /** @var \Symfony\Component\HttpKernel\HttpKernelInterface $kernel */
    $kernel = ($this->httpKernel)();
    $response = $kernel->handle($request, $type, $catch);
    if ($type === self::MAIN_REQUEST) {
      $this->countUnhandled($request);
    }
    return $response;
  }

  /**
   * Counts a request the kernel never handled, once its response is sent.
   *
   * Core dispatches kernel.terminate only for requests that reached the
   * kernel, so refusals here and page cache hits would go uncounted; on a
   * typical site, bots mostly fetch cached pages.
   */
  private function countUnhandled(Request $request): void {
    if ($this->recorder === NULL
      || !$request->attributes->has(AgentContextInterface::ATTRIBUTE)
      || $request->attributes->has(TerminateSubscriber::HANDLED)
      || !function_exists('drupal_register_shutdown_function')) {
      return;
    }
    $recorder = ($this->recorder)();
    assert($recorder instanceof TerminateSubscriber);
    drupal_register_shutdown_function(static fn () => $recorder->recordAfterResponse($request));
  }

}
