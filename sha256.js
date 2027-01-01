// SHA-256 in plain JavaScript (crypto.subtle is not available over HTTP)
const K = [], H0 = [];
for (let n = 2; K.length < 64; n++) {
  let prime = true;
  for (let d = 2; d * d <= n; d++) if (n % d === 0) prime = false;
  if (!prime) continue;
  if (H0.length < 8) H0.push((Math.sqrt(n) % 1) * 2 ** 32 >>> 0);
  K.push((Math.cbrt(n) % 1) * 2 ** 32 >>> 0);
}
function sha256(data) {
  const H = Int32Array.from(H0), w = new Int32Array(64);
  const rot = (x, n) => (x >>> n) | (x << (32 - n));
  const full = data.length - (data.length % 64);
  const tail = new Uint8Array(data.length % 64 < 56 ? 64 : 128);
  tail.set(data.subarray(full));
  tail[data.length % 64] = 0x80;
  const view = new DataView(tail.buffer);
  view.setUint32(tail.length - 8, Math.floor(data.length / 0x20000000));
  view.setUint32(tail.length - 4, (data.length * 8) >>> 0);
  function block(b, o) {
    for (let i = 0; i < 16; i++, o += 4) w[i] = (b[o] << 24) | (b[o+1] << 16) | (b[o+2] << 8) | b[o+3];
    for (let i = 16; i < 64; i++) {
      const x = w[i-15], y = w[i-2];
      w[i] = w[i-16] + (rot(x,7) ^ rot(x,18) ^ (x >>> 3)) + w[i-7] + (rot(y,17) ^ rot(y,19) ^ (y >>> 10));
    }
    let [a, b2, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rot(e,6) ^ rot(e,11) ^ rot(e,25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((rot(a,2) ^ rot(a,13) ^ rot(a,22)) + ((a & b2) ^ (a & c) ^ (b2 & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b2; b2 = a; a = (t1 + t2) | 0;
    }
    [a, b2, c, d, e, f, g, h].forEach((v, i) => H[i] += v);
  }
  for (let o = 0; o < full; o += 64) block(data, o);
  for (let o = 0; o < tail.length; o += 64) block(tail, o);
  return Array.from(H, v => (v >>> 0).toString(16).padStart(8, "0")).join("");
}
