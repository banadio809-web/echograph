<?php
declare(strict_types=1);

final class BridgeFrameException extends RuntimeException {
    public function __construct(public readonly string $errorCode, string $message) {
        parent::__construct($message);
    }
}

final class FrameIO {
    public const MAX_REQUEST_BYTES = 16777216;
    public const MAX_RESPONSE_BYTES = 33554432;

    /** Returns null only when EOF occurs before any byte of the next header. */
    public static function readFrame($stream, int $maximum): ?string {
        $header = self::readExact($stream, 4, true);
        if ($header === null) {
            return null;
        }
        $decoded = unpack('Nlength', $header);
        if (!is_array($decoded) || !isset($decoded['length'])) {
            throw new BridgeFrameException('E_PROTOCOL_MISMATCH', 'Invalid frame length header.');
        }
        $length = (int)$decoded['length'];
        if ($length > $maximum) {
            throw new BridgeFrameException('E_FRAME_TOO_LARGE', 'Incoming frame exceeds its size limit.');
        }
        return self::readExact($stream, $length, false);
    }

    public static function writeFrame($stream, string $payload, int $maximum): void {
        $length = strlen($payload);
        if ($length > $maximum || $length > 0xFFFFFFFF) {
            throw new BridgeFrameException('E_FRAME_TOO_LARGE', 'Outgoing frame exceeds its size limit.');
        }
        self::writeAll($stream, pack('N', $length) . $payload);
        if (!fflush($stream)) {
            throw new BridgeFrameException('E_WORKER_EXITED', 'Failed to flush protocol frame.');
        }
    }

    private static function readExact($stream, int $length, bool $allowInitialEof): ?string {
        if ($length === 0) {
            return '';
        }
        $buffer = '';
        while (strlen($buffer) < $length) {
            $chunk = fread($stream, $length - strlen($buffer));
            if ($chunk === false) {
                throw new BridgeFrameException('E_WORKER_EXITED', 'Failed to read protocol frame.');
            }
            if ($chunk === '') {
                if ($buffer === '' && $allowInitialEof && feof($stream)) {
                    return null;
                }
                throw new BridgeFrameException('E_WORKER_EXITED', 'Truncated protocol frame.');
            }
            $buffer .= $chunk;
        }
        return $buffer;
    }

    private static function writeAll($stream, string $buffer): void {
        $length = strlen($buffer);
        $offset = 0;
        while ($offset < $length) {
            $written = fwrite($stream, substr($buffer, $offset));
            if ($written === false || $written === 0) {
                throw new BridgeFrameException('E_WORKER_EXITED', 'Failed to write protocol frame.');
            }
            $offset += $written;
        }
    }
}