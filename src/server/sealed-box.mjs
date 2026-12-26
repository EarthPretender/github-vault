import nacl from 'tweetnacl';
import blakejs from 'blakejs';

/**
 * Pure-JS libsodium crypto_box_seal compatible with GitHub Actions / Dependabot / Codespaces Secrets API.
 * Format: ephemeralPublicKey (32 bytes) || nacl.box(plaintext, blake2b(ephemeralPk || recipientPk, 24), recipientPk, ephemeralSk)
 */
export function sealGitHubSecret(plaintext, recipientPublicKeyBase64) {
  if (typeof plaintext !== 'string') {
    throw new Error('Secret value must be a string.');
  }
  const recipientPk = Uint8Array.from(Buffer.from(recipientPublicKeyBase64, 'base64'));
  if (recipientPk.length !== nacl.box.publicKeyLength) {
    throw new Error(`Invalid GitHub public key length: expected 32 bytes, got ${recipientPk.length}`);
  }

  const ephemeral = nacl.box.keyPair();
  const nonceInput = new Uint8Array(ephemeral.publicKey.length + recipientPk.length);
  nonceInput.set(ephemeral.publicKey, 0);
  nonceInput.set(recipientPk, ephemeral.publicKey.length);

  const nonce = blakejs.blake2b(nonceInput, null, nacl.box.nonceLength);
  const messageBytes = Uint8Array.from(Buffer.from(plaintext, 'utf8'));
  const boxed = nacl.box(messageBytes, nonce, recipientPk, ephemeral.secretKey);

  const sealed = new Uint8Array(ephemeral.publicKey.length + boxed.length);
  sealed.set(ephemeral.publicKey, 0);
  sealed.set(boxed, ephemeral.publicKey.length);

  return Buffer.from(sealed).toString('base64');
}

/**
 * Helper used strictly in unit tests to verify libsodium crypto_box_seal_open roundtrip.
 */
export function openSealedBoxForTest(sealedBase64, recipientPublicKey, recipientSecretKey) {
  const sealed = Uint8Array.from(Buffer.from(sealedBase64, 'base64'));
  const ephemeralPk = sealed.slice(0, nacl.box.publicKeyLength);
  const boxed = sealed.slice(nacl.box.publicKeyLength);

  const nonceInput = new Uint8Array(ephemeralPk.length + recipientPublicKey.length);
  nonceInput.set(ephemeralPk, 0);
  nonceInput.set(recipientPublicKey, ephemeralPk.length);
  const nonce = blakejs.blake2b(nonceInput, null, nacl.box.nonceLength);

  const opened = nacl.box.open(boxed, nonce, ephemeralPk, recipientSecretKey);
  if (!opened) return null;
  return Buffer.from(opened).toString('utf8');
}
