<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Event;

use Drupal\Component\EventDispatcher\Event;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Dispatched once a signed (or impersonating) request has been verified.
 *
 * Runs in the HTTP middleware, before the page cache and before Drupal's
 * own request handling: the current user, the route and the theme are not
 * known yet. A subscriber may set a response to end the request there, for
 * example to require a verified agent on some paths. The event name is this
 * class name.
 */
final class RequestVerifiedEvent extends Event {

  /**
   * A response that ends the request, if a subscriber set one.
   */
  private ?Response $response = NULL;

  public function __construct(
    public readonly Request $request,
    public readonly RequestVerification $verification,
  ) {}

  /**
   * Ends the request with this response instead of handling it.
   *
   * Set "Cache-Control: private, no-store" on it unless it is safe for any
   * shared cache to reuse.
   */
  public function setResponse(Response $response): void {
    $this->response = $response;
    $this->stopPropagation();
  }

  /**
   * Returns the response a subscriber set, if any.
   */
  public function getResponse(): ?Response {
    return $this->response;
  }

}
