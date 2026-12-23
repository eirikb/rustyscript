import { core } from "ext:core/mod.js";
const crypto = core.loadExtScript("ext:deno_crypto/00_crypto.js");

import { applyToGlobal, nonEnumerable } from 'ext:rustyscript/rustyscript.js';
applyToGlobal({
    CryptoKey: nonEnumerable(crypto.CryptoKey),
    // Made on first use, as in Deno: it holds a handle that a snapshot cannot take
    crypto: { get: () => crypto.crypto },
    Crypto: nonEnumerable(crypto.Crypto),
    SubtleCrypto: nonEnumerable(crypto.SubtleCrypto),
});
