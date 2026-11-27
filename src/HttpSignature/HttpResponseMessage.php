<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Psr\Http\Message\ResponseInterface;

/**
 * A response message, with the request that produced it for "req" components.
 */
final class HttpResponseMessage implements HttpMessageInterface {

  /**
   * Field lines keyed by lowercased field name.
   *
   * @var array<string, list<string>>
   */
  private readonly array $fields;

  /**
   * Constructs a response message.
   *
   * @param int $status
   *   The three-digit status code.
   * @param array<string, string|list<string>> $fields
   *   Header fields keyed by name; a list holds one value per field line.
   * @param \Drupal\web_bot_auth\HttpSignature\HttpRequestMessage|null $request
   *   The request that triggered this response, if known.
   */
  public function __construct(
    public readonly int $status,
    array $fields = [],
    public readonly ?HttpRequestMessage $request = NULL,
  ) {
    $normalized = [];
    foreach ($fields as $name => $values) {
      $name = strtolower((string) $name);
      foreach ((array) $values as $value) {
        $normalized[$name][] = (string) $value;
      }
    }
    $this->fields = $normalized;
  }

  /**
   * Builds a message from a PSR-7 response and the request that fetched it.
   */
  public static function fromPsr7(ResponseInterface $response, HttpRequestMessage $request): self {
    $fields = [];
    foreach ($response->getHeaders() as $name => $values) {
      $fields[(string) $name] = array_values($values);
    }
    return new self($response->getStatusCode(), $fields, $request);
  }

  /**
   * {@inheritdoc}
   */
  public function isRequest(): bool {
    return FALSE;
  }

  /**
   * {@inheritdoc}
   */
  public function fieldValues(string $name): ?array {
    return $this->fields[$name] ?? NULL;
  }

}
