import { describe, expect, it } from 'vitest';
import { bytesToHex } from '../src/core/hmac.js';
import { blake2b } from '../src/rules/shared/blake2b.js';

const textEncoder = new TextEncoder();

describe('blake2b', () => {
  it('matches the RFC 7693 digest of "abc"', () => {
    expect(bytesToHex(blake2b(textEncoder.encode('abc'), 64))).toBe(
      'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
    );
  });

  it('matches the known digest of the empty string', () => {
    expect(bytesToHex(blake2b(new Uint8Array(0), 64))).toBe(
      '786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce',
    );
  });

  it('handles a multi-block message with a short output length', () => {
    const message = Uint8Array.from({ length: 200 }, (_, i) => i);
    expect(bytesToHex(blake2b(message, 5))).toBe('2691170854');
  });
});
