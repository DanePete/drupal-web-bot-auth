<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Symfony\Component\HttpFoundation\Request;

/**
 * Verifies the Web Bot Auth signatures on a request.
 */
interface RequestVerifierInterface {

  /**
   * Verifies a request.
   *
   * Never throws for anything a client sends: every failure is reported in
   * the result. May fetch (and cache) a key directory. The result is kept
   * on the request (the "_web_bot_auth" attribute), and asking about the
   * same request again returns it: verifying records nonces, so a second
   * verification would see the request's own nonce as a replay.
   */
  public function verify(Request $request): RequestVerification;

}
