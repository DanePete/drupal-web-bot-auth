<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Why a signature did or did not verify.
 *
 * The values are stable machine codes: they are stored in the traffic
 * report, logged, and shown by Drush, so they must never be renamed.
 */
enum Reason: string {

  case Verified = 'verified';
  case Unsigned = 'unsigned';

  // Header and parameter checks.
  case MalformedHeaders = 'malformed_headers';
  case OversizedHeaders = 'oversized_headers';
  case MissingSignatureValue = 'missing_signature_value';
  case MissingCreated = 'missing_created';
  case MissingExpires = 'missing_expires';
  case InvalidKeyId = 'invalid_keyid';
  case CreatedInFuture = 'created_in_future';
  case Expired = 'expired';
  case ValidityTooLong = 'validity_too_long';
  case InsufficientCoverage = 'insufficient_coverage';
  case SignatureAgentNotCovered = 'signature_agent_not_covered';
  case IncompleteChainedCoverage = 'incomplete_chained_coverage';
  case RequiredComponentMissing = 'required_component_missing';
  case ComponentUnresolvable = 'component_unresolvable';
  case ContentDigestMismatch = 'content_digest_mismatch';
  case InsecureTransport = 'insecure_transport';

  // Algorithm and cryptographic checks.
  case UnsupportedAlgorithm = 'unsupported_algorithm';
  case SymmetricAlgorithm = 'symmetric_algorithm';
  case AlgorithmMismatch = 'algorithm_mismatch';
  case AlgorithmUndetermined = 'algorithm_undetermined';
  case BadSignature = 'bad_signature';
  case NonceRequired = 'nonce_required';
  case ReplayedNonce = 'replayed_nonce';

  // Agent and key checks.
  case MissingSignatureAgent = 'missing_signature_agent';
  case InvalidSignatureAgent = 'invalid_signature_agent';
  case DeniedAgent = 'denied_agent';
  case UnknownAgent = 'unknown_agent';
  case UnknownKey = 'unknown_key';
  case KeyNotActive = 'key_not_active';
  case TestKey = 'test_key';
  case MissingDirectoryProof = 'missing_directory_proof';

  // Directory discovery.
  case BlockedAddress = 'blocked_address';
  case DnsFailure = 'dns_failure';
  case ConnectionFailed = 'connection_failed';
  case HttpStatus = 'http_status';
  case Redirect = 'redirect';
  case TooLarge = 'too_large';
  case BadContentType = 'bad_content_type';
  case BadContentEncoding = 'bad_content_encoding';
  case MalformedDirectory = 'malformed_directory';
  case TooManyKeys = 'too_many_keys';
  case FetchRateLimited = 'fetch_rate_limited';
  case DiscoveryBackoff = 'discovery_backoff';
  case DiscoveryInProgress = 'discovery_in_progress';
  case FetchDeferred = 'fetch_deferred';

  // Policy.
  case Impostor = 'impostor';

  /**
   * Returns the outcome this reason implies.
   */
  public function outcome(): Outcome {
    return match ($this) {
      self::Verified => Outcome::Verified,
      self::Unsigned => Outcome::None,
      self::UnknownAgent,
      self::UnknownKey,
      self::MissingDirectoryProof,
      self::BlockedAddress,
      self::DnsFailure,
      self::ConnectionFailed,
      self::HttpStatus,
      self::Redirect,
      self::TooLarge,
      self::BadContentType,
      self::BadContentEncoding,
      self::MalformedDirectory,
      self::TooManyKeys,
      self::FetchRateLimited,
      self::DiscoveryBackoff,
      self::DiscoveryInProgress,
      self::FetchDeferred,
      self::MissingSignatureAgent,
      self::InvalidSignatureAgent => Outcome::Unverified,
      default => Outcome::Invalid,
    };
  }

  /**
   * Whether this reason comes from fetching a key directory.
   */
  public function isDiscoveryFailure(): bool {
    return in_array($this, [
      self::BlockedAddress,
      self::DnsFailure,
      self::ConnectionFailed,
      self::HttpStatus,
      self::Redirect,
      self::TooLarge,
      self::BadContentType,
      self::BadContentEncoding,
      self::MalformedDirectory,
      self::TooManyKeys,
      self::FetchRateLimited,
      self::DiscoveryBackoff,
      self::DiscoveryInProgress,
      self::FetchDeferred,
    ], TRUE);
  }

  /**
   * Returns a short, translatable description for reports and logs.
   */
  public function label(): TranslatableMarkup {
    return match ($this) {
      self::Verified => new TranslatableMarkup('Verified'),
      self::Unsigned => new TranslatableMarkup('Not signed'),
      self::MalformedHeaders => new TranslatableMarkup('Signature headers could not be parsed'),
      self::OversizedHeaders => new TranslatableMarkup('Signature headers exceed the size limits'),
      self::MissingSignatureValue => new TranslatableMarkup('Signature-Input label has no Signature value'),
      self::MissingCreated => new TranslatableMarkup('Signature has no created time'),
      self::MissingExpires => new TranslatableMarkup('Signature has no expiry'),
      self::InvalidKeyId => new TranslatableMarkup('Key ID is not a JWK thumbprint'),
      self::CreatedInFuture => new TranslatableMarkup('Signature was created in the future'),
      self::Expired => new TranslatableMarkup('Signature has expired'),
      self::ValidityTooLong => new TranslatableMarkup('Signature is valid for longer than allowed'),
      self::InsufficientCoverage => new TranslatableMarkup('Signature covers neither @authority nor @target-uri'),
      self::SignatureAgentNotCovered => new TranslatableMarkup('Signature does not cover its Signature-Agent member'),
      self::IncompleteChainedCoverage => new TranslatableMarkup('Signature covers another signature without its inputs'),
      self::RequiredComponentMissing => new TranslatableMarkup('Signature does not cover a component this site requires'),
      self::ComponentUnresolvable => new TranslatableMarkup('A covered component is missing or malformed'),
      self::ContentDigestMismatch => new TranslatableMarkup('Content-Digest does not match the request body'),
      self::InsecureTransport => new TranslatableMarkup('Signed request arrived over plain HTTP'),
      self::UnsupportedAlgorithm => new TranslatableMarkup('Signature algorithm is not supported'),
      self::SymmetricAlgorithm => new TranslatableMarkup('Shared-secret algorithms are not allowed'),
      self::AlgorithmMismatch => new TranslatableMarkup('Signature algorithm does not match the key'),
      self::AlgorithmUndetermined => new TranslatableMarkup('Signature algorithm cannot be determined'),
      self::BadSignature => new TranslatableMarkup('Signature does not verify'),
      self::NonceRequired => new TranslatableMarkup('Signature has no nonce'),
      self::ReplayedNonce => new TranslatableMarkup('Nonce was already used'),
      self::MissingSignatureAgent => new TranslatableMarkup('No Signature-Agent for this signature'),
      self::InvalidSignatureAgent => new TranslatableMarkup('Signature-Agent is not a usable https URL'),
      self::DeniedAgent => new TranslatableMarkup('Agent is on the deny list'),
      self::UnknownAgent => new TranslatableMarkup('Agent is not on the allow list'),
      self::UnknownKey => new TranslatableMarkup('Directory does not provide this key'),
      self::KeyNotActive => new TranslatableMarkup('Key is outside its validity period'),
      self::TestKey => new TranslatableMarkup('Key is a published test key'),
      self::MissingDirectoryProof => new TranslatableMarkup('Directory response proof is missing or invalid'),
      self::BlockedAddress => new TranslatableMarkup('Directory host resolves to a blocked address'),
      self::DnsFailure => new TranslatableMarkup('Directory host does not resolve'),
      self::ConnectionFailed => new TranslatableMarkup('Directory could not be fetched'),
      self::HttpStatus => new TranslatableMarkup('Directory returned an error status'),
      self::Redirect => new TranslatableMarkup('Directory redirected (redirects are not followed)'),
      self::TooLarge => new TranslatableMarkup('Directory response is too large'),
      self::BadContentType => new TranslatableMarkup('Directory has the wrong media type'),
      self::BadContentEncoding => new TranslatableMarkup('Directory used an unsupported content coding'),
      self::MalformedDirectory => new TranslatableMarkup('Directory is not a valid JWK Set'),
      self::TooManyKeys => new TranslatableMarkup('Directory has too many keys'),
      self::FetchRateLimited => new TranslatableMarkup('Directory fetch limit reached'),
      self::DiscoveryBackoff => new TranslatableMarkup('Waiting before retrying a failed directory'),
      self::DiscoveryInProgress => new TranslatableMarkup('Directory fetch already in progress'),
      self::FetchDeferred => new TranslatableMarkup('Directory not fetched: one fetch per request'),
      self::Impostor => new TranslatableMarkup('User-Agent claims a known agent without its signature'),
    };
  }

}
