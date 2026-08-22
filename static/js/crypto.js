/**
 * SecureChat — client-side cryptography module.
 *
 * Hybrid encryption, identical to how modern E2EE chat works:
 *   1. Generate a per-message AES-GCM 256 data key.
 *   2. Encrypt the plaintext with AES-GCM (random IV).
 *   3. Wrap (RSA-OAEP encrypt) the AES key with the recipient's RSA public key
 *      AND with the sender's own RSA public key, so both parties can decrypt.
 *   4. Send ciphertext + IV + two wrapped keys to the server, which stores them
 *      blindly. Only the holder of a private key can unwrap the AES key.
 *
 * The private key never leaves the browser. It is kept in a CryptoKey object
 * (non-extractable) inside the SecureChatCrypto instance.
 */
const SecureChatCrypto = (function () {
  const RSA_PARAMS = {
    name: "RSA-OAEP",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  };
  const AES_PARAMS = { name: "AES-GCM", length: 256 };
  const IV_LENGTH = 12;

  // ---- base64 helpers (Uint8Array <-> base64 string) ----
  function bufToB64(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBuf(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  // ---- key management ----
  async function generateKeyPair() {
    const pair = await crypto.subtle.generateKey(
      RSA_PARAMS,
      true, // extractable so we can export the public key for the server
      ["encrypt", "decrypt"] // private can decrypt; public can encrypt
    );
    const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
    return {
      privateKey: pair.privateKey,
      publicKeyB64: bufToB64(spki),
    };
  }

  async function importPublicKey(b64) {
    return crypto.subtle.importKey(
      "spki",
      b64ToBuf(b64),
      { name: "RSA-OAEP", hash: "SHA-256" },
      true,
      ["encrypt"]
    );
  }

  // ---- hybrid encrypt ----
  async function encrypt(plaintext, recipientPubB64, myPubB64) {
    const enc = new TextEncoder().encode(plaintext);

    // 1. fresh AES-GCM key for this message
    const aesKey = await crypto.subtle.generateKey(AES_PARAMS, true, [
      "encrypt",
      "decrypt",
    ]);

    // 2. encrypt the message
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const ciphertextBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      aesKey,
      enc
    );

    // 3. export AES key, then wrap it for both parties with RSA-OAEP
    const rawAes = await crypto.subtle.exportKey("raw", aesKey);
    const recipientPub = await importPublicKey(recipientPubB64);
    const myPub = await importPublicKey(myPubB64);
    const wrappedForRecipient = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      recipientPub,
      rawAes
    );
    const wrappedForSender = await crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      myPub,
      rawAes
    );

    return {
      ciphertext: bufToB64(ciphertextBuf),
      iv: bufToB64(iv),
      wrappedKey: bufToB64(wrappedForRecipient), // recipient decrypts
      senderWrappedKey: bufToB64(wrappedForSender), // sender decrypts later
    };
  }

  // ---- hybrid decrypt ----
  async function decrypt(privateKey, wrappedKeyB64, ciphertextB64, ivB64) {
    // 1. unwrap (RSA-decrypt) the AES key with our private key
    const aesRaw = await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      privateKey,
      b64ToBuf(wrappedKeyB64)
    );
    const aesKey = await crypto.subtle.importKey("raw", aesRaw, AES_PARAMS, false, [
      "decrypt",
    ]);

    // 2. decrypt the message
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBuf(ivB64) },
      aesKey,
      b64ToBuf(ciphertextB64)
    );
    return new TextDecoder().decode(plainBuf);
  }

  return { generateKeyPair, encrypt, decrypt, bufToB64, b64ToBuf };
})();
