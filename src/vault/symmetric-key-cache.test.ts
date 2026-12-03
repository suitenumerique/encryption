import { beforeEach, describe, expect, it } from 'vitest';

import {
  clearSymmetricKeyCache,
  getCachedSymmetricKey,
  keepSymmetricKeysOnlyFor,
  setCachedSymmetricKey,
} from '@encryption/src/vault/symmetric-key-cache';

const WRAPPED = new Uint8Array([1, 2, 3]);
const DEK = new Uint8Array([9, 9, 9]);

describe('keepSymmetricKeysOnlyFor', () => {
  beforeEach(() => {
    clearSymmetricKeyCache();
    keepSymmetricKeysOnlyFor('alice');
  });

  it('keeps the cache while the same user goes on', () => {
    setCachedSymmetricKey('alice', WRAPPED, DEK);
    keepSymmetricKeysOnlyFor('alice');

    expect(getCachedSymmetricKey('alice', WRAPPED)).toEqual(DEK);
  });

  it("drops the previous user's keys when another user takes over", () => {
    setCachedSymmetricKey('alice', WRAPPED, DEK);
    keepSymmetricKeysOnlyFor('bob');
    keepSymmetricKeysOnlyFor('alice');

    expect(getCachedSymmetricKey('alice', WRAPPED)).toBeNull();
  });

  it("does not take a key from the previous user's operation still running after the switch", () => {
    keepSymmetricKeysOnlyFor('bob');
    setCachedSymmetricKey('alice', WRAPPED, DEK);
    keepSymmetricKeysOnlyFor('alice');

    expect(getCachedSymmetricKey('alice', WRAPPED)).toBeNull();
  });
});
