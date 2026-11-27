<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\RequestVerifierInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Serves the verification result attached to the request.
 */
class AgentContext implements AgentContextInterface {

  public function __construct(
    protected readonly RequestStack $requestStack,
    protected readonly RequestVerifierInterface $verifier,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function getVerification(?Request $request = NULL): RequestVerification {
    // Signatures arrive on the main request; sub-requests (403/404 pages,
    // ESI) inherit its result.
    $request ??= $this->requestStack->getMainRequest();
    if ($request === NULL) {
      return RequestVerification::unsigned();
    }
    $verification = $request->attributes->get(self::ATTRIBUTE);
    if ($verification instanceof RequestVerification) {
      return $verification;
    }
    $verification = $request->headers->has('signature-input')
      ? $this->verifier->verify($request)
      : RequestVerification::unsigned();
    $request->attributes->set(self::ATTRIBUTE, $verification);
    return $verification;
  }

  /**
   * {@inheritdoc}
   */
  public function isVerified(?Request $request = NULL): bool {
    return $this->getVerification($request)->isVerified();
  }

  /**
   * {@inheritdoc}
   */
  public function isKnownAgent(?string $knownAgentId = NULL, ?Request $request = NULL): bool {
    $known = $this->getVerification($request)->verifiedKnownAgents();
    return $knownAgentId === NULL ? $known !== [] : in_array($knownAgentId, $known, TRUE);
  }

}
