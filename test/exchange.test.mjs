import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify, scryptSync, X509Certificate} from 'node:crypto';
import {readSource} from '../support/sources.mjs';

test('同型号设备具有独立登记，监护资格不通用', async () => {
  const {roles, presence} = await readSource('training');
  const {registry, reports} = await readSource('units');
  assert.equal(registry[0].model, registry[1].model);
  assert(!roles[1].units.includes(registry[1].unit));
  assert(roles[2].units.includes(registry[1].unit));
  assert.equal(reports[1].intent, reports[3].intent);
  assert(reports[1].at < presence[1].at && reports[3].at > presence[2].at);
});

test('联调资料的声明能用登记公钥验证', async () => {
  const {trust, entries} = await readSource('equipment-proofs');
  for (const {issuer, payload, signature} of entries) {
    const bytes = Buffer.from(payload, 'base64url');
    assert.equal(JSON.parse(bytes).iss, issuer);
    assert(verify(null, bytes, createPublicKey(trust[issuer]), Buffer.from(signature, 'base64url')));
  }
  assert(entries.length > 1);
});
