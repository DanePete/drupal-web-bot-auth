<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

/**
 * The verifier outcomes of draft-ietf-webbotauth-httpsig-protocol-01 C.1.
 *
 * "Unverified" is kept distinct from "invalid": a directory that could not
 * be fetched says nothing about the signer, so it must never be treated as
 * proof of forgery, nor as success.
 */
enum Outcome: string {

  // The request carried no Web Bot Auth signature.
  case None = 'none';

  // The signature and key material validate.
  case Verified = 'verified';

  // The signature, covered components, key or freshness checks fail.
  case Invalid = 'invalid';

  // Not enough information to decide, such as a failed directory fetch.
  case Unverified = 'unverified';

}
