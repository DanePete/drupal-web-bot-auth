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
   * the result. May fetch (and cache) a key directory.
   */
  public function verify(Request $request): RequestVerification;

}
