import { SecurityGuardUtil } from '../src/common/security-guard.util';
import { BadRequestException } from '@nestjs/common';

describe('SecurityGuardUtil (SSRF & Resource Limits Unit Test)', () => {
  describe('SSRF Protection', () => {
    it('পাবলিক ইন্টারনেট ডোমেইন (e.g. https://api.github.com) অনুমোদন করা উচিত', () => {
      const url = SecurityGuardUtil.validateSafeUrl('https://api.github.com/repos/test');
      expect(url.hostname).toBe('api.github.com');
    });

    it('লোকালহোস্ট ও লুপব্যাক আইপি (127.0.0.1 / localhost) ব্লক করা উচিত', () => {
      expect(() => SecurityGuardUtil.validateSafeUrl('http://localhost:3000')).toThrow(BadRequestException);
      expect(() => SecurityGuardUtil.validateSafeUrl('http://127.0.0.1:8080')).toThrow(BadRequestException);
    });

    it('ক্লাউড মেটাডাটা সার্ভিস (AWS/GCP IMDS: 169.254.169.254) ব্লক করা উচিত', () => {
      expect(() => SecurityGuardUtil.validateSafeUrl('http://169.254.169.254/latest/meta-data')).toThrow(BadRequestException);
    });

    it('প্রাইভেট নেটওয়ার্ক আইপি (192.168.x.x, 10.x.x.x) ব্লক করা উচিত', () => {
      expect(() => SecurityGuardUtil.validateSafeUrl('http://192.168.1.1/admin')).toThrow(BadRequestException);
      expect(() => SecurityGuardUtil.validateSafeUrl('http://10.0.0.5/api')).toThrow(BadRequestException);
    });
  });

  describe('Repository Archive & Resource Limits', () => {
    it('রিসোর্স লিমিট কনস্ট্যান্ট ডিফাইন থাকা উচিত', () => {
      expect(SecurityGuardUtil.ARCHIVE_LIMITS.MAX_FILE_COUNT).toBe(5000);
      expect(SecurityGuardUtil.ARCHIVE_LIMITS.MAX_TOTAL_SIZE_BYTES).toBe(100 * 1024 * 1024);
    });
  });
});
