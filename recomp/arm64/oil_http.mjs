// Only public startup JSON is relayed. No credentials, personal data or arbitrary URLs.
const origin = 'https://jxhyoss.oss-cn-hangzhou.aliyuncs.com/';
export const oilConfigUrls = new Set([
  origin + 'jxhy_state_7723_1.0.0.json',
  origin + 'jxhy_festivals.json',
  origin + 'OilMining/jxhy_1.0.0_OilMining_m7723.json',
]);

export function oilConfigImports({state, string, reserve, release, view}) {
  const {requests, handlers, request} = state;
  const forget = ptr => {
    const entry = requests.get(ptr);
    if (entry) {
      requests.delete(ptr);
      if (handlers.get(entry.handler) === entry) handlers.delete(entry.handler);
    }
    return 0n;
  };
  const encode = value => {
    if (value == null) return 0n;
    if (value.length > 65536) throw new Error('Oil Mining HTTP response exceeds transfer limit');
    const addr = reserve(BigInt(4 + value.length * 2));
    if (!addr) throw new Error('Oil Mining HTTP response allocation failed');
    const out = view(addr, 4 + value.length * 2);
    out.setUint32(0, value.length, true);
    for (let i = 0; i < value.length; ++i) out.setUint16(4 + i * 2, value.charCodeAt(i), true);
    return addr;
  };
  const reply = (entry, field) => entry.reply ? field(entry.reply) : entry.pending.then(field);
  return {
    oil_http_track(ptr, uri, handler) {
      forget(ptr);
      if (!ptr || !uri || !handler) return 0n;
      const url = string(uri);
      if (!oilConfigUrls.has(url)) return 0n;
      const entry = {url, handler};
      requests.set(ptr, entry);
      handlers.set(handler, entry);
      return 0n;
    },
    oil_http_send(ptr) {
      const entry = requests.get(ptr);
      if (entry && !entry.pending) {
        entry.pending = Promise.resolve().then(() => request(entry.url)).then(
          res => ({status: res.status, text: res.text, error: res.status < 200 || res.status >= 300 ? `HTTP ${res.status}` : null}),
          error => ({status: 0, text: null, error: error.message || String(error)}),
        ).then(res => entry.reply = res);
      }
      return 0n;
    },
    oil_http_result(ptr) {
      const entry = requests.get(ptr);
      if (!entry) return -1n;
      if (!entry.pending) return 0n;
      return reply(entry, res => !res.status ? 2n : res.error ? 3n : 1n);
    },
    oil_http_status(ptr) {
      const res = requests.get(ptr);
      return res?.pending ? reply(res, x => BigInt(x.status)) : -1n;
    },
    oil_http_error(ptr) {
      const entry = requests.get(ptr);
      return entry?.pending ? reply(entry, x => encode(x.error)) : -1n;
    },
    oil_http_text(ptr) {
      const entry = handlers.get(ptr);
      return entry?.pending ? reply(entry, x => encode(x.text)) : -1n;
    },
    oil_http_forget: forget,
    oil_http_release(ptr) { release(ptr); return 0n; },
  };
}
