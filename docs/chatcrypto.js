// Secure Chat Lab: the lab's two ciphers, ported to the browser, plus a small two-user chat
// engine for the static replay page (docs/), so visitors can type their own messages there.
//
// The algorithms and wire formats match the Python code exactly (tests/test_replay_crypto.py
// checks this both ways with Node):
//   DES:     DES-CBC, PKCS#7 padding, random 8-byte IV, base64(iv + ciphertext)    crypto/des_crypto.py
//   ElGamal: shared 2048-bit safe-prime group, g = 2, 254-byte chunks prefixed with 0x01,
//            each block [c1, c2] = [g^k, m * y^k] mod p                             crypto/elgamal_crypto.py
//   Images:  DES-CBC body; with ElGamal a random one-time DES key is ElGamal-wrapped client/file_share.py
// Coursework, like the Python original: DES is obsolete and BigInt maths is not constant-time.
(function (root) {
  "use strict";
  const rand = n => { const b = new Uint8Array(n); root.crypto.getRandomValues(b); return b; };
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const concat = (...parts) => { const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
  const b64 = { enc(b) { let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); },
                dec(s) { const r = atob(s); const b = new Uint8Array(r.length); for (let i = 0; i < r.length; i++) b[i] = r.charCodeAt(i); return b; } };
  const utf8 = { enc: s => new TextEncoder().encode(s), dec: b => new TextDecoder("utf-8", { fatal: true }).decode(b) };

  // ------------------------------------------------------------------ DES (FIPS 46-3)
  const IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
  const PERM = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
  const PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
  const PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
  const SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
  const SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]];
  const FP = new Array(64); IP.forEach((src, i) => { FP[src - 1] = i + 1; });

  // SP[i][six bits] = P(S_i output placed in nibble i): one lookup per S-box per round.
  const SP = SBOX.map((box, i) => Array.from({ length: 64 }, (_, v) => {
    const s = box[(((v >> 4) & 2) | (v & 1)) * 16 + ((v >> 1) & 15)];
    const pre = s << (28 - 4 * i) >>> 0;
    let out = 0;
    PERM.forEach((src, j) => { if ((pre >>> (32 - src)) & 1) out |= 1 << (31 - j); });
    return out >>> 0;
  }));

  // Permute a 64-bit block held as [hi, lo] (bit 1 = MSB of hi, as in the standard's tables).
  function permute64(hi, lo, table) {
    let h = 0, l = 0;
    for (let i = 0; i < 64; i++) {
      const p = table[i], bit = p <= 32 ? (hi >>> (32 - p)) & 1 : (lo >>> (64 - p)) & 1;
      if (i < 32) h |= bit << (31 - i); else l |= bit << (63 - i);
    }
    return [h >>> 0, l >>> 0];
  }

  function subkeys(key) {
    const bit = p => (key[(p - 1) >> 3] >> (7 - ((p - 1) & 7))) & 1;
    let c = 0, d = 0;
    for (let i = 0; i < 28; i++) { c = (c << 1) | bit(PC1[i]); d = (d << 1) | bit(PC1[i + 28]); }
    const rot = (x, n) => ((x << n) | (x >>> (28 - n))) & 0xfffffff;
    return SHIFTS.map(n => {
      c = rot(c, n); d = rot(d, n);
      const k = PC2.map(p => (p <= 28 ? (c >>> (28 - p)) : (d >>> (56 - p))) & 1);
      return Array.from({ length: 8 }, (_, i) => k.slice(6 * i, 6 * i + 6).reduce((a, b) => (a << 1) | b, 0));
    });
  }

  function feistel(r, k) {
    let out = 0;
    for (let i = 0; i < 8; i++) {
      // E-expansion: group i is bits 4i .. 4i+5 of R (1-based, cyclic: bit 0 is bit 32).
      // Rotate left so that bit 4i becomes the MSB, then keep the top six bits.
      const n = (4 * i + 31) & 31;
      const e = (((r << n) | (r >>> (32 - n))) >>> 26) & 63;
      out |= SP[i][e ^ k[i]];
    }
    return out >>> 0;
  }

  function cryptBlock(hi, lo, keys, decrypt) {
    let [l, r] = permute64(hi, lo, IP);
    for (let round = 0; round < 16; round++) {
      const next = (l ^ feistel(r, keys[decrypt ? 15 - round : round])) >>> 0;
      l = r; r = next;
    }
    return permute64(r, l, FP);
  }

  class DESCipher {
    constructor(key = utf8.enc("secret12")) {
      const k = new Uint8Array(8).fill(0x30); k.set(key.slice(0, 8));  // key[:8].ljust(8, b"0")
      this.key = k; this.keys = subkeys(k);
    }
    encryptBytes(data, iv = rand(8)) {
      const n = 8 - (data.length % 8), padded = new Uint8Array(data.length + n);
      padded.set(data); padded.fill(n, data.length);
      const out = new Uint8Array(8 + padded.length); out.set(iv);
      const dv = new DataView(out.buffer);
      let ph = dv.getUint32(0), pl = dv.getUint32(4);
      for (let o = 0; o < padded.length; o += 8) {
        const view = new DataView(padded.buffer, o, 8);
        [ph, pl] = cryptBlock((view.getUint32(0) ^ ph) >>> 0, (view.getUint32(4) ^ pl) >>> 0, this.keys, false);
        dv.setUint32(8 + o, ph); dv.setUint32(12 + o, pl);
      }
      return out;
    }
    decryptBytes(blob) {
      if (blob.length < 16 || blob.length % 8) throw new Error("Data must be padded to 8 byte boundary in CBC mode");
      const src = new DataView(blob.buffer, blob.byteOffset, blob.length);
      const out = new Uint8Array(blob.length - 8), dv = new DataView(out.buffer);
      for (let o = 8; o < blob.length; o += 8) {
        const [h, l] = cryptBlock(src.getUint32(o), src.getUint32(o + 4), this.keys, true);
        dv.setUint32(o - 8, (h ^ src.getUint32(o - 8)) >>> 0); dv.setUint32(o - 4, (l ^ src.getUint32(o - 4)) >>> 0);
      }
      const n = out[out.length - 1];
      if (n < 1 || n > 8 || out.subarray(out.length - n).some(x => x !== n)) throw new Error("Padding is incorrect.");
      return out.slice(0, out.length - n);
    }
    encrypt(text) { return b64.enc(this.encryptBytes(utf8.enc(text))); }
    decrypt(b64text) { return utf8.dec(this.decryptBytes(b64.dec(b64text))); }
  }

  // ------------------------------------------------------------------ ElGamal
  const P = BigInt("0xc95b39d7d570378d9dad95be99fcbd7dc23d3d342740f1fc5d5b0e43bc10b403" +
    "b180b96c97b079ca8e795e6a2bc14f780a086bd968fb11c894d0c582a5b9f285ecf1e407d082898738a49a8c4032b37c22d0f163bb02171239acee65c34b614c" +
    "1bdc28fff5d762089ba8da474fafdb40ac0a520a245909400ef29eb59b98999603fdfd52b07a1bc12e4991f3e006b397f9434c1e3fad6edb0d505f380854e7f2" +
    "b735ce7680d5c32fac1e8f85edee12de0830b9eac80462a5c8fe6e218bd342a8ac659579452decc9adadc21678034b981d0b6c46052762d9499b1bdd7f57cc8e" +
    "fc4c785dd76541ef2e0831de70e43f7d1af0117d1bd7f1c4a9f7c2af902bf48f");
  const G = 2n, Q = (P - 1n) / 2n;
  const BITS = P.toString(2).length;
  const CHUNK_SIZE = Math.floor((BITS - 1) / 8) - 1;  // 254, as in Python

  function modpow(base, exp, mod) {  // 4-bit fixed window
    const t = [1n, base % mod];
    for (let i = 2; i < 16; i++) t.push(t[i - 1] * t[1] % mod);
    let r = 1n;
    for (const c of exp.toString(16)) {
      r = r * r % mod; r = r * r % mod; r = r * r % mod; r = r * r % mod;
      const d = parseInt(c, 16); if (d) r = r * t[d] % mod;
    }
    return r;
  }
  const toBig = b => b.length ? BigInt("0x" + hex(b)) : 0n;
  const toBytes = n => { let h = n.toString(16); if (h.length % 2) h = "0" + h; return Uint8Array.from(h.match(/../g), x => parseInt(x, 16)); };
  function randBetween(lo, hi) {  // uniform in [lo, hi], rejection sampling
    const span = hi - lo + 1n, bytes = Math.ceil(span.toString(2).length / 8);
    const mask = (1n << BigInt(span.toString(2).length)) - 1n;
    for (;;) { const v = toBig(rand(bytes)) & mask; if (v < span) return lo + v; }
  }

  function validatePublicKey(pk) {
    let p, g, y;
    try { p = BigInt(pk.p); g = BigInt(pk.g); y = BigInt(pk.y); } catch (e) { throw new Error("malformed ElGamal public key"); }
    if (p !== P || g !== G) throw new Error("ElGamal public key uses an unsupported group");
    if (!(1n < y && y < P - 1n)) throw new Error("invalid ElGamal public value");
    return y;
  }

  class ElGamalCipher {
    constructor(x) { this.x = x === undefined ? randBetween(2n, Q - 1n) : BigInt(x); this.y = modpow(G, this.x, P); }
    get publicKey() { return { p: P, g: G, y: this.y }; }
    encryptBytes(data, publicKey = this.publicKey) {
      const y = validatePublicKey(publicKey), blocks = [];
      for (let i = 0; i < Math.max(data.length, 1); i += CHUNK_SIZE) {
        const m = toBig(concat([1], data.subarray(i, i + CHUNK_SIZE))), k = randBetween(1n, Q - 1n);
        blocks.push([modpow(G, k, P), m * modpow(y, k, P) % P]);
      }
      return blocks;
    }
    decryptBytes(blocks) {
      const parts = [];
      for (const [a, b] of blocks) {
        const c1 = BigInt(a), c2 = BigInt(b);
        if (!(0n < c1 && c1 < P && 0n < c2 && c2 < P)) throw new Error("ElGamal block out of range");
        const s = modpow(c1, this.x, P), chunk = toBytes(c2 * modpow(s, P - 2n, P) % P);
        if (chunk[0] !== 1) throw new Error("ElGamal block was not encrypted for this key");
        parts.push(chunk.subarray(1));
      }
      return concat(...parts);
    }
    encrypt(text, publicKey) { return this.encryptBytes(utf8.enc(text), publicKey); }
    decrypt(blocks) { return utf8.dec(this.decryptBytes(blocks)); }
  }

  // ------------------------------------------------------------------ images (client/file_share.py)
  const MAGIC = [["image/png", [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]], ["image/jpeg", [0xff, 0xd8, 0xff]],
    ["image/gif", [0x47, 0x49, 0x46, 0x38]], ["image/bmp", [0x42, 0x4d]]];
  function detectImageType(d) {
    for (const [mime, sig] of MAGIC) if (sig.every((v, i) => d[i] === v)) return mime;
    if (d.length >= 12 && String.fromCharCode(...d.subarray(0, 4)) === "RIFF" && String.fromCharCode(...d.subarray(8, 12)) === "WEBP") return "image/webp";
    return null;
  }
  async function sha256hex(data) {
    if (root.crypto && root.crypto.subtle) return hex(new Uint8Array(await root.crypto.subtle.digest("SHA-256", data)));
    return null;  // insecure context (e.g. plain http): the byte-for-byte comparison below still runs
  }

  // ------------------------------------------------------------------ chat engine for the replay page
  // Two users with their own ElGamal keys and the demo DES key, a relay that forwards frames,
  // and the same event / response shapes demo/lab.py produces, so the lab page renders them as-is.
  const MAX_IMAGE = 5 * 1024 * 1024;
  const pyJsonLen = v => {  // byte length of Python's json.dumps(v) + "\n" (", " / ": " separators, ensure_ascii)
    const walk = x => typeof x === "bigint" ? x.toString().length
      : Array.isArray(x) ? 2 + x.reduce((s, e) => s + walk(e), 0) + Math.max(0, x.length - 1) * 2
      : x !== null && typeof x === "object" ? 2 + Object.entries(x).reduce((s, [k, e]) => s + walk(k) + 2 + walk(e), 0) + Math.max(0, Object.keys(x).length - 1) * 2
      : typeof x === "string" ? JSON.stringify(x).replace(/[^\x00-\x7f]/g, "uXXXXX").length
      : JSON.stringify(x).length;
    return walk(v) + 1;
  };
  function cipherView(algorithm, encrypted) {
    if (algorithm === "DES") {
      const raw = b64.dec(encrypted);
      return { kind: "DES-CBC", iv: hex(raw.subarray(0, 8)), body_hex: hex(raw.subarray(8, 72)), bytes: raw.length,
               blocks: (raw.length - 8) / 8, base64: encrypted.slice(0, 400) };
    }
    const first = encrypted[0] || [0n, 0n];
    return { kind: "ElGamal", blocks: encrypted.length, bytes: encrypted.length * 2 * 256,
             c1: BigInt(first[0]).toString(16).slice(0, 96), c2: BigInt(first[1]).toString(16).slice(0, 96) };
  }
  function summary(frame) {
    if (frame.type === "message") return `${frame.algorithm} ciphertext, ${cipherView(frame.algorithm, frame.encrypted).bytes} bytes`;
    return `encrypted image '${frame.filename}', ${frame.size.toLocaleString("en-US")} bytes plaintext`;
  }
  function tamperFrame(frame) {  // same bit flips as demo/lab.py tamper()
    if (frame.type === "message" && frame.algorithm === "DES") {
      const raw = b64.dec(frame.encrypted); raw[Math.min(10, raw.length - 1)] ^= 1; frame.encrypted = b64.enc(raw);
      return "flipped bit 0 of ciphertext byte 10";
    }
    if (frame.type === "message") {
      const [c1, c2] = frame.encrypted[0]; frame.encrypted = [[c1, (c2 ^ 1n) % P], ...frame.encrypted.slice(1)];
      return "flipped lowest bit of c2 in block 1";
    }
    const raw = b64.dec(frame.encrypted); raw[11] ^= 1; frame.encrypted = b64.enc(raw);
    return "flipped one bit in the image ciphertext";
  }
  const now = () => (root.performance ? root.performance.now() : Date.now());
  const yieldUI = () => new Promise(r => setTimeout(r, 0));

  function createEngine(opts = {}) {
    const users = ["alice", "bob"], des = new DESCipher(), keys = {}, messages = {};
    const urlFor = opts.urlFor || ((bytes, mime) => URL.createObjectURL(new Blob([bytes], { type: mime })));
    let counter = 0;
    const key = u => (keys[u] = keys[u] || new ElGamalCipher());
    users.forEach(key);

    async function send({ from, to, algorithm, text, image, filename }, tamper = false) {
      if (!users.includes(from) || !["DES", "ElGamal"].includes(algorithm)) throw new Error("unknown user or algorithm");
      to = to || users[1 - users.indexOf(from)];
      const msg = { id: `r${++counter}-${Date.now() % 100000}`, from, to, algorithm, status: "sending", tampered: !!tamper };
      const t0 = now(), events = [];
      let frame, data;
      if (image != null) {
        data = b64.dec(image);
        if (data.length > MAX_IMAGE) throw new Error("image is larger than 5 MB");
        const mime = detectImageType(data);
        if (!mime) throw new Error("not a supported image (png, jpg, gif, bmp, webp)");
        const name = String(filename || "image.png").replace(/[^\w.-]/g, "_").slice(0, 60);
        Object.assign(msg, { kind: "image", plaintext: `[image] ${name}`, plain_bytes: data.length, sent_url: urlFor(data, mime) });
        const e0 = now(), fields = { filename: name, size: data.length, sha256: await sha256hex(data) };
        let blob;
        if (algorithm === "DES") blob = des.encryptBytes(data);
        else { const sk = rand(8); blob = new DESCipher(sk).encryptBytes(data); fields.key = key(from).encryptBytes(sk, key(to).publicKey); }
        msg.enc_ms = now() - e0;
        frame = { type: "file", from, to, algorithm, mime, ...fields, encrypted: b64.enc(blob) };
      } else {
        if (typeof text !== "string" || !text.length || text.length > 20000) throw new Error("message must be 1 to 20,000 characters");
        Object.assign(msg, { kind: "text", plaintext: text, plain_bytes: utf8.enc(text).length });
        const e0 = now();
        const encrypted = algorithm === "DES" ? des.encrypt(text) : key(from).encrypt(text, key(to).publicKey);
        msg.enc_ms = now() - e0;
        frame = { type: "message", from, to, algorithm, encrypted };
        msg.cipher = cipherView(algorithm, encrypted);
        msg._cipher = encrypted;
      }
      const wire = (src, dst, note) => events.push({ kind: "wire", src, dst, type: frame.type, bytes: pyJsonLen(frame), algorithm,
        summary: summary(frame), plaintext_on_wire: false, tampered: note || null,
        cipher: frame.type === "message" ? cipherView(algorithm, frame.encrypted)
          : (() => { const raw = b64.dec(frame.encrypted); return { kind: "image", bytes: raw.length, body_hex: hex(raw.subarray(8, 72)), wrapped_key: algorithm === "ElGamal" }; })() });
      const note = tamper ? tamperFrame(frame) : null;
      wire(from, "server", note);   // sender -> relay (Eve can change it here)
      wire("server", to, null);     // relay -> receiver, byte for byte
      await yieldUI();
      // ---- receiver side
      const d0 = now();
      try {
        if (frame.type === "file") {
          const blob = b64.dec(frame.encrypted);
          const got = algorithm === "DES" ? des.decryptBytes(blob) : new DESCipher(key(to).decryptBytes(frame.key)).decryptBytes(blob);
          const digest = await sha256hex(got);
          if ((digest !== null && digest !== frame.sha256) || got.length !== data.length || got.some((v, i) => v !== data[i]))
            throw new Error("checksum mismatch: file was corrupted or tampered with");
          const mime = detectImageType(got);
          if (!mime) throw new Error("received file is not a valid image");
          Object.assign(msg, { dec_ms: now() - d0, received_url: urlFor(got, mime), intact: true });
        } else {
          const received = algorithm === "DES" ? des.decrypt(frame.encrypted) : key(to).decrypt(frame.encrypted);
          Object.assign(msg, { received, dec_ms: now() - d0, intact: received === text });
        }
        msg.status = "delivered";
      } catch (e) {
        const reason = e instanceof TypeError && /encoded data/i.test(e.message) ? "'utf-8' codec can't decode the decrypted bytes" : e.message;
        Object.assign(msg, { status: "rejected", error: `could not process incoming message: ${reason}` });
      }
      msg.e2e_ms = now() - t0;
      messages[msg.id] = msg;
      const out = Object.fromEntries(Object.entries(msg).filter(([k]) => !k.startsWith("_")));
      events.push({ kind: "chat", message: out });
      return { message: out, events };
    }

    function eve(id) {
      const msg = messages[id];
      if (!msg || !msg._cipher) throw new Error("pick a text message");
      const attempts = [];
      const attempt = (how, fn) => {
        const t0 = now();
        try { attempts.push({ how, ok: true, result: fn().slice(0, 200), ms: now() - t0 }); }
        catch (e) { attempts.push({ how, ok: false, result: `failed: ${e.message}`, ms: now() - t0 }); }
      };
      let note;
      if (msg.algorithm === "DES") {
        attempt("random guessed key", () => new DESCipher(rand(8)).decrypt(msg._cipher));
        attempt("the demo pre-shared key 'secret12'", () => des.decrypt(msg._cipher));
        note = "DES security is only the shared key. Anyone holding it (it is public in this demo) reads everything; without it, " +
               "the key space is 2^56 ≈ 7.2e16, which is brute-forceable with dedicated hardware in about a day.";
      } else {
        attempt("her own ElGamal private key", () => { new ElGamalCipher().decrypt(msg._cipher); return "decrypted (should never happen)"; });
        note = "Only the recipient's private exponent x opens it. Recovering x from y = g^x mod p is the discrete-log problem " +
               "in a 2048-bit group (~112-bit security).";
      }
      return { id, algorithm: msg.algorithm, attempts, note };
    }

    return { send, eve, has: id => id in messages, keys };
  }

  const api = { DESCipher, ElGamalCipher, P, G, Q, CHUNK_SIZE, b64, utf8, hex, cipherView, createEngine };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ChatCrypto = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
