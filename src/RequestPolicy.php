<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\Component\Utility\Crypt;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\StringTranslation\TranslationInterface;
use Drupal\web_bot_auth\Event\RequestVerifiedEvent;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\StructuredField\InnerList;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\Serializer;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\RequestVerifier;
use Drupal\web_bot_auth\Verification\SignatureResult;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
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
    protected readonly ?RequestStack $requestStack = NULL,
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
      return $this->refuse(Response::HTTP_FORBIDDEN, new TranslatableMarkup('Requests from this agent are not accepted.', [], [], $this->stringTranslation), $request, $settings);
    }
    // Before "verified": anyone can publish keys and sign as an agent of
    // their own making, and that signature does not make them the agent
    // whose User-Agent they borrowed.
    if ($verification->impostorOf !== NULL && $this->claims->action === ClaimMatcher::ACTION_BLOCK) {
      return $this->refuse(Response::HTTP_FORBIDDEN, new TranslatableMarkup('This User-Agent is reserved for an agent that signs its requests, and this request is not signed by it.', [], [], $this->stringTranslation), $request, $settings);
    }
    if ($verification->isVerified()) {
      return NULL;
    }
    // A denied agent's signature counts as invalid in the report, but its
    // refusal is the deny setting's to decide, not this one's.
    $invalid = array_filter($verification->signatures, static fn (SignatureResult $result): bool => $result->outcome() === Outcome::Invalid && $result->reason !== Reason::DeniedAgent);
    if ($settings->invalidAction === 'block' && ($verification->failure?->outcome() === Outcome::Invalid || $invalid !== [])) {
      // Draft section 5.4: unparsable signature fields may get a 400.
      $status = in_array($verification->failure, [Reason::MalformedHeaders, Reason::OversizedHeaders], TRUE) ? Response::HTTP_BAD_REQUEST : Response::HTTP_FORBIDDEN;
      return $this->refuse($status, new TranslatableMarkup('The request signature could not be verified.', [], [], $this->stringTranslation), $request, $settings);
    }
    return NULL;
  }

  /**
   * Builds a refusal that no cache will store.
   *
   * Language negotiation has not run yet in a middleware, so the message is
   * in the site's default language.
   *
   * @param int $status
   *   The status code.
   * @param \Drupal\Core\StringTranslation\TranslatableMarkup $message
   *   The message.
   * @param \Symfony\Component\HttpFoundation\Request|null $request
   *   The request being refused, which translating the message may need.
   * @param \Drupal\web_bot_auth\VerifierSettings|null $settings
   *   The settings, when the caller has read them already.
   */
  protected function refuse(int $status, TranslatableMarkup $message, ?Request $request = NULL, ?VerifierSettings $settings = NULL): Response {
    $settings ??= VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    return new Response($this->render($message, $request) . "\n", $status, [
      'Content-Type' => 'text/plain; charset=UTF-8',
      'Cache-Control' => 'private, no-store',
      'Accept-Signature' => $this->acceptSignature($settings),
      'X-Content-Type-Options' => 'nosniff',
    ]);
  }

  /**
   * Says what a signature must look like to be accepted (draft section 5.3).
   *
   * All of it: the field is the one thing a refused agent has to go on, so
   * a signer that does exactly as asked must not be refused again for a
   * component or a nonce this site requires and the field left out.
   */
  protected function acceptSignature(VerifierSettings $settings): string {
    $names = ['@authority'];
    foreach ($settings->requiredComponents as $name) {
      // The Signature-Agent member is asked for with its key, below, and a
      // query parameter cannot be asked for without saying which one.
      if ($name !== 'signature-agent' && $name !== '@query-param' && !in_array($name, $names, TRUE) && SignatureBaseBuilder::isRequestComponentName($name)) {
        $names[] = $name;
      }
    }
    $components = array_map(static fn (string $name): Item => new Item($name), $names);
    $components[] = new Item('signature-agent', ['key' => 'sig1']);
    $parameters = ['created' => TRUE, 'expires' => TRUE];
    if ($settings->replayProtection === 'nonce_required') {
      // RFC 9421 section 5.1: the verifier names the nonce to sign with. Any
      // value does, as long as no two refusals name the same one.
      $parameters['nonce'] = Crypt::randomBytesBase64(16);
    }
    $parameters['tag'] = RequestVerifier::TAG;
    return Serializer::serializeDictionary(['sig1' => new InnerList($components, $parameters)]);
  }

  /**
   * Translates a message while the request is not on the request stack yet.
   *
   * A middleware runs ahead of DrupalKernel::preHandle(), which is what puts
   * the request on the stack. Interface Translation notes the path of the
   * request that first uses a string, so on a site whose default language is
   * not English it fails without a current request, and the refusal would
   * leave as a server error. The request is on the stack only while the
   * message is rendered.
   */
  private function render(TranslatableMarkup $message, ?Request $request): string {
    $push = $request !== NULL && $this->requestStack !== NULL && $this->requestStack->getCurrentRequest() === NULL;
    if ($push) {
      $this->requestStack->push($request);
    }
    try {
      return (string) $message;
    }
    catch (\Throwable) {
      // Whatever a translator needs that is not there this early, a refusal
      // stays a refusal: the messages have no placeholders.
      return $message->getUntranslatedString();
    }
    finally {
      if ($push) {
        $this->requestStack->pop();
      }
    }
  }

}
