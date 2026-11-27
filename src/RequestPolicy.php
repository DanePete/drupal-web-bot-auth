<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\StringTranslation\TranslationInterface;
use Drupal\web_bot_auth\Event\RequestVerifiedEvent;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\SignatureResult;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Decides what happens to a request after verification.
 *
 * "Tag" only records the result for other code; "block" answers 403 with an
 * Accept-Signature field saying what would be accepted (draft section 5.3).
 * Requests that are merely unverified (a directory could not be fetched)
 * are never blocked, not even by the impostor check: appendix C.1 and C.10
 * warn against treating that as either success or forgery.
 */
class RequestPolicy {

  public function __construct(
    protected readonly ConfigFactoryInterface $configFactory,
    protected readonly EventDispatcherInterface $eventDispatcher,
    protected readonly ClaimMatcher $claims,
    protected readonly TranslationInterface $stringTranslation,
  ) {}

  /**
   * Returns a response ending the request, or NULL to let it continue.
   *
   * @phpstan-impure
   *   The answer depends on configuration and event subscribers.
   */
  public function apply(Request $request, RequestVerification $verification): ?Response {
    $event = new RequestVerifiedEvent($request, $verification);
    $this->eventDispatcher->dispatch($event);
    if ($event->getResponse() !== NULL) {
      return $event->getResponse();
    }
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    // A signature verified as a denied agent is refused even when another
    // signature on the request verified: adding a signature from a
    // directory of one's own must not unlock a denied identity.
    $reasons = array_map(static fn (SignatureResult $result): Reason => $result->reason, $verification->signatures);
    if ($settings->deniedAction === 'block' && in_array(Reason::DeniedAgent, $reasons, TRUE)) {
      return $this->refuse(Response::HTTP_FORBIDDEN, new TranslatableMarkup('Requests from this agent are not accepted.', [], [], $this->stringTranslation));
    }
    if ($verification->isVerified()) {
      return NULL;
    }
    if ($verification->impostorOf !== NULL && $this->claims->action === ClaimMatcher::ACTION_BLOCK) {
      return $this->refuse(Response::HTTP_FORBIDDEN, new TranslatableMarkup('This User-Agent is reserved for an agent that signs its requests, and this request is not signed by it.', [], [], $this->stringTranslation));
    }
    // A denied agent's signature counts as invalid in the report, but its
    // refusal is the deny setting's to decide, not this one's.
    $invalid = array_filter($verification->signatures, static fn (SignatureResult $result): bool => $result->outcome() === Outcome::Invalid && $result->reason !== Reason::DeniedAgent);
    if ($settings->invalidAction === 'block' && ($verification->failure?->outcome() === Outcome::Invalid || $invalid !== [])) {
      // Draft section 5.4: unparsable signature fields may get a 400.
      $status = in_array($verification->failure, [Reason::MalformedHeaders, Reason::OversizedHeaders], TRUE) ? Response::HTTP_BAD_REQUEST : Response::HTTP_FORBIDDEN;
      return $this->refuse($status, new TranslatableMarkup('The request signature could not be verified.', [], [], $this->stringTranslation));
    }
    return NULL;
  }

  /**
   * Builds a refusal that no cache will store.
   *
   * Language negotiation has not run yet in a middleware, so the message is
   * in the site's default language.
   */
  protected function refuse(int $status, TranslatableMarkup $message): Response {
    return new Response($message . "\n", $status, [
      'Content-Type' => 'text/plain; charset=UTF-8',
      'Cache-Control' => 'private, no-store',
      'Accept-Signature' => 'sig1=("@authority" "signature-agent";key="sig1");created;expires;tag="web-bot-auth"',
      'X-Content-Type-Options' => 'nosniff',
    ]);
  }

}
