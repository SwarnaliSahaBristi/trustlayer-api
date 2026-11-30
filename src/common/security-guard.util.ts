import { BadRequestException } from '@nestjs/common';

export class SecurityGuardUtil {
  /**
   * Block loopback, private IPv4, link-local, and AWS/Cloud metadata endpoints
   */
  private static readonly BLOCKED_HOSTNAMES = [
    'localhost',
    '127.0.0.1',
    '0.0.0.0',
    '169.254.169.254', // AWS/GCP Instance Metadata Service (IMDS)
    'metadata.google.internal',
  ];

  /**
   * 1. SSRF Protection: Validates that a target URL is public and not pointing to internal network
   */
  static validateSafeUrl(rawUrl: string): URL {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new BadRequestException('Invalid target URL');
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new BadRequestException('Only HTTP and HTTPS protocols are permitted');
    }

    const host = parsed.hostname.toLowerCase();

    // Check blocked hostnames
    if (this.BLOCKED_HOSTNAMES.includes(host)) {
      throw new BadRequestException('SSRF Defense: Internal and metadata endpoints are blocked');
    }

    // Check private IPv4 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8)
    const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    const match = host.match(ipv4Regex);
    if (match) {
      const first = parseInt(match[1], 10);
      const second = parseInt(match[2], 10);

      if (
        first === 127 || // Loopback
        first === 10 || // Private 10.x.x.x
        first === 0 ||
        (first === 172 && second >= 16 && second <= 31) || // Private 172.16-31.x.x
        (first === 192 && second === 168) || // Private 192.168.x.x
        (first === 169 && second === 254) // Link-local / Cloud metadata
      ) {
        throw new BadRequestException('SSRF Defense: Private IP ranges are forbidden');
      }
    }

    return parsed;
  }

  /**
   * 2. Repository Archive & Extraction Limits (Zip Bomb Defense)
   */
  static readonly ARCHIVE_LIMITS = {
    MAX_FILE_COUNT: 5000, // Maximum allowable files per repository
    MAX_TOTAL_SIZE_BYTES: 100 * 1024 * 1024, // Maximum 100 MB total uncompressed size
    MAX_SINGLE_FILE_SIZE_BYTES: 10 * 1024 * 1024, // Maximum 10 MB per single file
  };
}
