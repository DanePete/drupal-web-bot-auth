<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\StreamInterface;

/**
 * A response sink that stops accepting bytes past a limit.
 *
 * Returning a short write from the cURL write callback aborts the transfer,
 * so an oversized or endless directory never fills memory, whether or not
 * the server announced a Content-Length.
 */
final class BoundedSink implements StreamInterface {

  /**
   * The wrapped stream.
   */
  private readonly StreamInterface $stream;

  /**
   * Bytes accepted so far.
   */
  private int $written = 0;

  /**
   * Whether more bytes than allowed were offered.
   */
  private bool $overflowed = FALSE;

  public function __construct(
    private readonly int $limit,
  ) {
    $this->stream = Utils::streamFor(Utils::tryFopen('php://temp', 'w+'));
  }

  /**
   * {@inheritdoc}
   */
  public function write(string $string): int {
    $length = strlen($string);
    if ($this->overflowed || $this->written + $length > $this->limit) {
      $this->overflowed = TRUE;
      return 0;
    }
    $this->written += $length;
    return $this->stream->write($string);
  }

  /**
   * Whether the limit was exceeded.
   */
  public function overflowed(): bool {
    return $this->overflowed;
  }

  /**
   * Returns everything accepted.
   */
  public function contents(): string {
    $this->stream->rewind();
    return $this->stream->getContents();
  }

  /**
   * {@inheritdoc}
   */
  public function __toString(): string {
    return $this->contents();
  }

  /**
   * {@inheritdoc}
   */
  public function close(): void {
    $this->stream->close();
  }

  /**
   * {@inheritdoc}
   */
  public function detach() {
    return $this->stream->detach();
  }

  /**
   * {@inheritdoc}
   */
  public function getSize(): ?int {
    return $this->stream->getSize();
  }

  /**
   * {@inheritdoc}
   */
  public function tell(): int {
    return $this->stream->tell();
  }

  /**
   * {@inheritdoc}
   */
  public function eof(): bool {
    return $this->stream->eof();
  }

  /**
   * {@inheritdoc}
   */
  public function isSeekable(): bool {
    return $this->stream->isSeekable();
  }

  /**
   * {@inheritdoc}
   */
  public function seek(int $offset, int $whence = SEEK_SET): void {
    $this->stream->seek($offset, $whence);
  }

  /**
   * {@inheritdoc}
   */
  public function rewind(): void {
    $this->stream->rewind();
  }

  /**
   * {@inheritdoc}
   */
  public function isWritable(): bool {
    return !$this->overflowed;
  }

  /**
   * {@inheritdoc}
   */
  public function isReadable(): bool {
    return $this->stream->isReadable();
  }

  /**
   * {@inheritdoc}
   */
  public function read(int $length): string {
    return $this->stream->read($length);
  }

  /**
   * {@inheritdoc}
   */
  public function getContents(): string {
    return $this->stream->getContents();
  }

  /**
   * {@inheritdoc}
   */
  public function getMetadata(?string $key = NULL): mixed {
    return $this->stream->getMetadata($key);
  }

}
