// Crush IndexedDB fixture generator.
//
// Runs in a real browser (Chromium, Firefox, WebKit), started by
// run_generator.py. It writes the databases the fixtures are made of and
// posts a description of everything it wrote to /result; that description is
// the ground truth of the *.expected.json files (what the page wrote, not what
// any decoder reads).
//
// The value cases follow the tag lists in ../README.md (coverage matrix).
// Values a browser refuses to store (DataCloneError) are listed under
// "skipped" with the browser's error, never left out silently.
//
// Value description format ("JS value tree"), shared with the decoders'
// JSON output (crush/formats/indexeddb/jsvalue.py):
//   {"t": "<kind>", ...}; objects carry "id" (first-visit order) and a
//   second visit of the same object is {"t": "ref", "id": n}.
//   Numbers are strings ("NaN", "Infinity", "-Infinity", "-0", String(n)).
"use strict";

const LOG = [];
function log(msg) {
  LOG.push(msg);
  document.getElementById("log").textContent = LOG.join("\n");
}

// ---------------------------------------------------------------- helpers

function numRepr(n) {
  if (Number.isNaN(n)) return "NaN";
  if (n === Infinity) return "Infinity";
  if (n === -Infinity) return "-Infinity";
  if (n === 0 && 1 / n < 0) return "-0";
  return String(n);
}

function hex(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of u8) s += b.toString(16).padStart(2, "0");
  return s;
}

// Deterministic pseudo-random bytes (xorshift32), so regenerated fixtures
// hold the same content.
function prng(seed, length) {
  const out = new Uint8Array(length);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < length; i++) {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5; x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

async function sha256(buf) {
  return hex(await crypto.subtle.digest("SHA-256", buf));
}

const TYPED_ARRAYS = [
  "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
  "Int32Array", "Uint32Array", "Float16Array", "Float32Array", "Float64Array",
  "BigInt64Array", "BigUint64Array",
];

function isIndexKey(k, length) {
  const n = Number(k);
  return String(n >>> 0) === k && n >>> 0 !== 4294967295 && n < length;
}

// Strings and buffers longer than this are described by length and SHA-256
// (a string's over its UTF-16LE code units, so lone surrogates count
// exactly) instead of their content, to keep the expected files small.
const DIGEST_ABOVE = 4096;

function utf16le(s) {
  const u16 = new Uint16Array(s.length);
  for (let i = 0; i < s.length; i++) u16[i] = s.charCodeAt(i);
  return u16.buffer;
}

// Describes a JS value as a "JS value tree". Async parts (Blob contents,
// CryptoKey export, digests) are collected in `pending` and filled in
// afterwards.
function describe(value, seen, pending) {
  const t = typeof value;
  if (value === undefined) return { t: "undefined" };
  if (value === null) return { t: "null" };
  if (t === "boolean") return { t: "boolean", v: value };
  if (t === "number") return { t: "number", v: numRepr(value) };
  if (t === "bigint") return { t: "bigint", v: value.toString() };
  if (t === "string") {
    if (value.length <= DIGEST_ABOVE) return { t: "string", v: value };
    const node = { t: "string", length: value.length };
    pending.push(sha256(utf16le(value)).then((h) => { node.sha256_utf16le = h; }));
    return node;
  }
  if (seen.has(value)) return { t: "ref", id: seen.get(value) };
  const id = seen.size;
  seen.set(value, id);
  const tag = Object.prototype.toString.call(value).slice(8, -1);
  const node = { id };
  const props = (obj, skipIndexOf) => {
    const out = [];
    for (const k of Object.keys(obj)) {
      if (skipIndexOf !== undefined && isIndexKey(k, skipIndexOf)) continue;
      out.push([k, describe(obj[k], seen, pending)]);
    }
    return out;
  };
  if (value instanceof Boolean) return Object.assign(node, { t: "Boolean", v: value.valueOf() });
  if (value instanceof Number) return Object.assign(node, { t: "Number", v: numRepr(value.valueOf()) });
  if (value instanceof String) return Object.assign(node, { t: "String", v: value.valueOf() });
  if (tag === "BigInt") return Object.assign(node, { t: "BigInt", v: value.valueOf().toString() });
  if (value instanceof Date) return Object.assign(node, { t: "Date", v: numRepr(value.getTime()) });
  if (value instanceof RegExp) return Object.assign(node, { t: "RegExp", source: value.source, flags: value.flags });
  if (Array.isArray(value)) {
    const items = [];
    for (let i = 0; i < value.length; i++) {
      if (Object.prototype.hasOwnProperty.call(value, i)) items.push([i, describe(value[i], seen, pending)]);
    }
    return Object.assign(node, { t: "Array", length: value.length, items, props: props(value, value.length) });
  }
  if (value instanceof Map) {
    const entries = [];
    for (const [k, v] of value) entries.push([describe(k, seen, pending), describe(v, seen, pending)]);
    return Object.assign(node, { t: "Map", entries });
  }
  if (value instanceof Set) {
    const items = [];
    for (const v of value) items.push(describe(v, seen, pending));
    return Object.assign(node, { t: "Set", items });
  }
  if (value instanceof ArrayBuffer) {
    Object.assign(node, { t: "ArrayBuffer", byteLength: value.byteLength });
    if (value.byteLength <= DIGEST_ABOVE) node.hex = hex(value);
    else pending.push(sha256(value.slice(0)).then((h) => { node.sha256 = h; }));
    if (value.resizable) Object.assign(node, { resizable: true, maxByteLength: value.maxByteLength });
    return node;
  }
  if (ArrayBuffer.isView(value)) {
    Object.assign(node, {
      t: tag, buffer: describe(value.buffer, seen, pending),
      byteOffset: value.byteOffset, byteLength: value.byteLength,
    });
    if (tag !== "DataView") node.length = value.length;
    return node;
  }
  if (value instanceof Error) {
    Object.assign(node, { t: "Error", name: value.name, message: value.message });
    if ("cause" in value) node.cause = describe(value.cause, seen, pending);
    return node;
  }
  if (typeof File !== "undefined" && value instanceof File) {
    Object.assign(node, { t: "File", name: value.name, type: value.type, size: value.size, lastModified: value.lastModified });
    pending.push(value.arrayBuffer().then(async (b) => { node.sha256 = await sha256(b); if (b.byteLength <= 64) node.hex = hex(b); }));
    return node;
  }
  if (typeof Blob !== "undefined" && value instanceof Blob) {
    Object.assign(node, { t: "Blob", type: value.type, size: value.size });
    pending.push(value.arrayBuffer().then(async (b) => { node.sha256 = await sha256(b); if (b.byteLength <= 64) node.hex = hex(b); }));
    return node;
  }
  if (typeof FileList !== "undefined" && value instanceof FileList) {
    return Object.assign(node, { t: "FileList", files: Array.from(value, (f) => describe(f, seen, pending)) });
  }
  if (typeof CryptoKey !== "undefined" && value instanceof CryptoKey) {
    const alg = {};
    for (const [k, v] of Object.entries(value.algorithm)) {
      if (k === "hash") alg.hash = v.name;
      else if (k === "publicExponent") alg.publicExponent = hex(v);
      else alg[k] = v;
    }
    Object.assign(node, { t: "CryptoKey", type: value.type, extractable: value.extractable, algorithm: alg, usages: [...value.usages] });
    if (value.extractable) {
      const format = value.type === "private" ? "pkcs8" : value.type === "public" ? "spki" : "raw";
      pending.push(crypto.subtle.exportKey(format, value).then((b) => { node.exported = { format, hex: hex(b) }; }, (e) => { node.exported = { error: String(e) }; }));
    }
    return node;
  }
  if (typeof DOMException !== "undefined" && value instanceof DOMException) {
    return Object.assign(node, { t: "DOMException", name: value.name, message: value.message });
  }
  if (typeof DOMQuad !== "undefined" && value instanceof DOMQuad) {
    return Object.assign(node, { t: "DOMQuad", points: [value.p1, value.p2, value.p3, value.p4].map((p) => [p.x, p.y, p.z, p.w].map(numRepr)) });
  }
  if (typeof DOMPointReadOnly !== "undefined" && value instanceof DOMPointReadOnly) {
    return Object.assign(node, { t: tag, values: [value.x, value.y, value.z, value.w].map(numRepr) });
  }
  if (typeof DOMRectReadOnly !== "undefined" && value instanceof DOMRectReadOnly) {
    return Object.assign(node, { t: tag, values: [value.x, value.y, value.width, value.height].map(numRepr) });
  }
  if (typeof DOMMatrixReadOnly !== "undefined" && value instanceof DOMMatrixReadOnly) {
    const m = value;
    return Object.assign(node, {
      t: tag, is2D: m.is2D,
      values: [m.m11, m.m12, m.m13, m.m14, m.m21, m.m22, m.m23, m.m24, m.m31, m.m32, m.m33, m.m34, m.m41, m.m42, m.m43, m.m44].map(numRepr),
    });
  }
  if (typeof ImageData !== "undefined" && value instanceof ImageData) {
    return Object.assign(node, { t: "ImageData", width: value.width, height: value.height, colorSpace: value.colorSpace, dataHex: hex(value.data) });
  }
  if (typeof ImageBitmap !== "undefined" && value instanceof ImageBitmap) {
    return Object.assign(node, { t: "ImageBitmap", width: value.width, height: value.height });
  }
  if (typeof FileSystemHandle !== "undefined" && value instanceof FileSystemHandle) {
    return Object.assign(node, { t: tag, name: value.name, kind: value.kind });
  }
  if (typeof RTCCertificate !== "undefined" && value instanceof RTCCertificate) {
    return Object.assign(node, { t: "RTCCertificate", expires: numRepr(value.expires) });
  }
  return Object.assign(node, { t: "Object", props: props(value) });
}

async function describeAll(value) {
  const pending = [];
  const node = describe(value, new Map(), pending);
  await Promise.all(pending);
  return node;
}

function describeKey(key) {
  if (typeof key === "number") return { t: "number", v: numRepr(key) };
  if (typeof key === "string") return { t: "string", v: key };
  if (key instanceof Date) return { t: "date", v: numRepr(key.getTime()) };
  if (key instanceof ArrayBuffer) return { t: "binary", hex: hex(key) };
  if (ArrayBuffer.isView(key)) return { t: "binary", hex: hex(new Uint8Array(key.buffer, key.byteOffset, key.byteLength)) };
  if (Array.isArray(key)) return { t: "array", items: key.map(describeKey) };
  return { t: "invalid", v: String(key) };
}

// ------------------------------------------------------------ IDB promises

function req(r) {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

function done(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error || new Error("aborted"));
  });
}

function openDb(name, version, upgrade) {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(name, version);
    r.onupgradeneeded = (ev) => upgrade(r.result, r.transaction, ev.oldVersion);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
    r.onblocked = () => reject(new Error("blocked"));
  });
}

// ------------------------------------------------------------------ record

const RESULT = {
  generator: "crush/tests/fixtures/indexeddb/generator/generate.js",
  userAgent: navigator.userAgent,
  origin: location.origin,
  operations: [],   // every write, in order, with what was written
  skipped: [],      // values the browser refused, with its error
  readback: {},     // the final state as this browser reads it back
};

async function put(db, store, value, key, label, op = "put") {
  // Described first: reading Blob contents is async, and an IDB transaction
  // commits as soon as it has no pending request.
  const desc = await describeAll(value);
  const tx = db.transaction(store, "readwrite");
  const os = tx.objectStore(store);
  try {
    const r = key === undefined ? os[op](value) : os[op](value, key);
    const usedKey = await req(r);
    await done(tx);
    RESULT.operations.push({ db: db.name, store, op, label, key: describeKey(usedKey), value: desc });
  } catch (e) {
    try { tx.abort(); } catch (_) { /* already finished */ }
    RESULT.skipped.push({ db: db.name, store, op, label, key: key === undefined ? null : describeKey(key), error: `${e && e.name}: ${e && e.message}` });
    log(`skipped ${label}: ${e && e.name}: ${e && e.message}`);
  }
}

async function del(db, store, key, label) {
  const tx = db.transaction(store, "readwrite");
  await req(tx.objectStore(store).delete(key));
  await done(tx);
  RESULT.operations.push({ db: db.name, store, op: "delete", label, key: describeKey(key) });
}

async function clearStore(db, store, label) {
  const tx = db.transaction(store, "readwrite");
  await req(tx.objectStore(store).clear());
  await done(tx);
  RESULT.operations.push({ db: db.name, store, op: "clear", label });
}

// ------------------------------------------------------------------- cases

async function valueCases() {
  const cases = [];
  const add = (label, make) => cases.push([label, make]);

  // primitives
  add("undefined", () => undefined);
  add("null", () => null);
  add("true", () => true);
  add("false", () => false);
  for (const [l, n] of [["zero", 0], ["neg_zero", -0], ["one", 1], ["minus_one", -1],
    ["int32_max", 2147483647], ["int32_min", -2147483648], ["uint32_max", 4294967295],
    ["above_uint32", 4294967296], ["below_int32", -2147483649], ["fraction", 1.5],
    ["neg_fraction", -0.1], ["nan", NaN], ["inf", Infinity], ["neg_inf", -Infinity],
    ["max_safe", Number.MAX_SAFE_INTEGER], ["min_value", Number.MIN_VALUE], ["max_value", Number.MAX_VALUE]]) {
    add(`number_${l}`, () => n);
  }
  for (const [l, b] of [["zero", 0n], ["one", 1n], ["minus_one", -1n], ["two_pow_63", 2n ** 63n],
    ["minus_two_pow_63", -(2n ** 63n)], ["two_pow_64", 2n ** 64n], ["minus_two_pow_64_plus_1", -(2n ** 64n) - 1n],
    ["big", 123456789012345678901234567890123456789n], ["minus_big", -987654321098765432109876543210n]]) {
    add(`bigint_${l}`, () => b);
  }
  add("string_empty", () => "");
  add("string_ascii", () => "Hello, IndexedDB");
  add("string_latin1", () => "Grüße, café, ñ, ÿ");
  add("string_two_byte", () => "日本語テキスト Ελληνικά Русский");
  add("string_non_bmp", () => "emoji 😀 and 𝄞 clef");
  add("string_lone_surrogate", () => "lone \ud800 surrogate");
  add("string_nul", () => "a\u0000b");

  // wrapper objects
  add("boolean_object_true", () => new Boolean(true));
  add("boolean_object_false", () => new Boolean(false));
  add("number_object", () => new Number(-12.5));
  add("number_object_nan", () => new Number(NaN));
  add("string_object", () => new String("wrapped ü 😀"));
  add("bigint_object", () => Object(-42n));

  // dates
  add("date", () => new Date(Date.UTC(2026, 11, 27, 13, 45, 30, 123)));
  add("date_before_1970", () => new Date(Date.UTC(1900, 0, 1, 0, 0, 0, 1)));
  add("date_invalid", () => new Date(NaN));
  add("date_max", () => new Date(8.64e15));
  add("date_min", () => new Date(-8.64e15));

  // regexps
  add("regexp", () => /ab+c/gi);
  add("regexp_all_flags", () => new RegExp("x.y", "dgimsuy"));
  add("regexp_v_flag", () => new RegExp("[\\p{L}--[a-z]]", "v"));

  // arrays
  add("array_dense", () => [1, "two", 3.5, null, undefined, true]);
  add("array_empty", () => []);
  add("array_holes_few", () => { const a = [1, 2, 3, 4, 5, 6]; delete a[1]; delete a[4]; return a; });
  add("array_holes_many", () => { const a = []; a[0] = "first"; a[99] = "last"; return a; });
  add("array_trailing_hole", () => { const a = [1, 2]; a.length = 4; return a; });
  add("array_undefined_vs_hole", () => { const a = [undefined, , undefined]; return a; });
  add("array_with_props", () => { const a = [1, 2]; a.extra = "prop"; a["-1"] = "negative"; return a; });
  add("array_nested", () => [[1, [2, [3, []]]], { a: [4] }]);
  add("array_doubles", () => [1.5, 2.5, -0, NaN]);
  add("array_sparse_doubles", () => { const a = []; a[0] = 1.5; a[50] = 2.5; return a; });

  // objects
  add("object_empty", () => ({}));
  add("object_simple", () => ({ a: 1, b: "two", c: [3], d: { e: null } }));
  add("object_integer_keys", () => ({ 2: "two", 1: "one", "01": "zero-one", name: "x" }));
  add("object_unicode_keys", () => ({ "ключ": 1, "😀": 2, "": 3 }));
  add("object_nested_deep", () => { let o = { leaf: true }; for (let i = 0; i < 40; i++) o = { child: o }; return o; });
  add("object_shared_ref", () => { const s = { shared: 1 }; return { a: s, b: s, c: [s] }; });
  add("object_cycle", () => { const o = { name: "self" }; o.me = o; return o; });
  add("array_cycle", () => { const a = [1]; a.push(a); return a; });
  add("map_cycle", () => { const m = new Map(); m.set("self", m); return m; });

  // Map / Set (keys equal in Python but distinct in JS)
  add("map_mixed_keys", () => new Map([[1, "number"], ["1", "string"], [true, "boolean"], [1.5, "float"],
    [null, "null"], [undefined, "undefined"], [NaN, "nan"], [0, "zero"]]));
  add("map_object_keys", () => { const k = { k: 1 }; return new Map([[k, "object key"], [[1, 2], "array key"], [k, "same object again"]]); });
  add("map_empty", () => new Map());
  add("set_mixed", () => new Set([1, "1", true, 1.5, null, undefined, NaN, 0]));
  add("set_objects", () => { const o = { o: 1 }; return new Set([o, { o: 1 }, [1]]); });
  add("map_with_props", () => { const m = new Map([["k", "v"]]); m.extra = "prop"; return m; });

  // ArrayBuffer / typed arrays / DataView
  add("arraybuffer", () => new Uint8Array([0, 1, 0x7f, 0x80, 0xfe, 0xff]).buffer);
  add("arraybuffer_empty", () => new ArrayBuffer(0));
  add("arraybuffer_resizable", () => { const b = new ArrayBuffer(4, { maxByteLength: 16 }); new Uint8Array(b).set([9, 8, 7, 6]); return b; });
  for (const name of TYPED_ARRAYS) {
    if (typeof self[name] !== "function") {
      RESULT.skipped.push({ db: "crush_types", store: "values", op: "put", label: `typed_${name}`, key: null, error: `${name} not defined in this browser` });
      continue;
    }
    const big = name.startsWith("Big");
    add(`typed_${name}`, () => new self[name](big ? [0n, 1n, -1n, 2n ** 62n] : [0, 1, -1, 127, 128, 255, 256, 1.5]));
  }
  add("typed_view_offset", () => { const b = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).buffer; return new Uint16Array(b, 2, 3); });
  add("typed_shared_buffer", () => { const b = new ArrayBuffer(8); new Uint8Array(b).set([1, 2, 3, 4, 5, 6, 7, 8]); return { u8: new Uint8Array(b, 1, 2), i32: new Int32Array(b, 4, 1), raw: b }; });
  add("dataview", () => { const b = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x01]).buffer; return new DataView(b, 1, 3); });

  // errors
  add("error", () => new Error("plain error"));
  add("error_types", () => [new EvalError("eval"), new RangeError("range"), new ReferenceError("ref"), new SyntaxError("syntax"), new TypeError("type"), new URIError("uri")]);
  add("error_cause", () => new Error("outer", { cause: { inner: 1 } }));

  // DOM / platform objects
  add("blob", () => new Blob(["hello blob"], { type: "text/plain" }));
  add("blob_empty_type", () => new Blob([new Uint8Array([0, 1, 2, 255])]));
  add("file", () => new File(["file content"], "notes.txt", { type: "text/plain", lastModified: Date.UTC(2025, 5, 1, 8, 30) }));
  add("file_png_type", () => new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], "image ü.png", { type: "image/png", lastModified: Date.UTC(2024, 1, 29) }));
  add("filelist", () => {
    const dt = new DataTransfer();
    dt.items.add(new File(["one"], "one.txt", { type: "text/plain", lastModified: 1000 }));
    dt.items.add(new File(["two"], "two.bin", { type: "application/octet-stream", lastModified: 2000 }));
    return dt.files;
  });
  add("blob_and_shared_ref", () => { const s = { s: 1 }; return [new Blob(["x"]), s, s]; });
  add("dompoint", () => new DOMPoint(1, 2, 3, 4));
  add("dompoint_readonly", () => new DOMPointReadOnly(-1, 0.5, 0, 1));
  add("domrect", () => new DOMRect(1, 2, 30, 40));
  add("domrect_readonly", () => new DOMRectReadOnly(0, 0, 1.5, 2.5));
  add("domquad", () => new DOMQuad(new DOMPoint(0, 0), new DOMPoint(1, 0), new DOMPoint(1, 1), new DOMPoint(0, 1)));
  add("dommatrix_2d", () => new DOMMatrix([1, 2, 3, 4, 5, 6]));
  add("dommatrix_3d", () => new DOMMatrix([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 10, 20, 30, 1]));
  add("dommatrix_readonly", () => new DOMMatrixReadOnly([2, 0, 0, 2, 0, 0]));
  add("imagedata", () => new ImageData(new Uint8ClampedArray([255, 0, 0, 255, 0, 255, 0, 128]), 2, 1));
  add("domexception", () => new DOMException("custom message", "NotFoundError"));

  const asyncCases = [];
  const addAsync = (label, make) => asyncCases.push([label, make]);
  addAsync("cryptokey_aes_extractable", () => crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]));
  addAsync("cryptokey_aes_non_extractable", () => crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, ["encrypt"]));
  addAsync("cryptokey_hmac", () => crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]));
  addAsync("cryptokey_ecdsa", () => crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]).then((p) => [p.privateKey, p.publicKey]));
  addAsync("cryptokey_rsa", () => crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt", "decrypt"]).then((p) => [p.privateKey, p.publicKey]));
  addAsync("cryptokey_ed25519", () => crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]).then((p) => [p.privateKey, p.publicKey]));
  addAsync("cryptokey_x25519", () => crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]).then((p) => [p.privateKey, p.publicKey]));
  addAsync("cryptokey_hkdf", () => crypto.subtle.importKey("raw", new Uint8Array(16), "HKDF", false, ["deriveBits"]));
  addAsync("imagebitmap", () => createImageBitmap(new ImageData(new Uint8ClampedArray(16).fill(200), 2, 2)));
  addAsync("filesystem_directory_handle", () => navigator.storage.getDirectory());
  addAsync("filesystem_file_handle", () => navigator.storage.getDirectory().then((d) => d.getFileHandle("opfs-file.txt", { create: true })));
  addAsync("rtccertificate", () => RTCPeerConnection.generateCertificate({ name: "ECDSA", namedCurve: "P-256" }));
  return [cases, asyncCases];
}

function keyCases() {
  return [
    ["key_number_zero", 0], ["key_number_negative", -1.5], ["key_number_large", 2 ** 53],
    ["key_number_neg_inf", -Infinity], ["key_number_inf", Infinity],
    ["key_string_empty", ""], ["key_string_ascii", "abc"], ["key_string_latin1", "äöü ß"],
    ["key_string_u007f", "\u007fſĀ"], ["key_string_cjk", "日本"],
    ["key_string_non_bmp", "😀𝄞"], ["key_string_lone_surrogate", "\udc00x"],
    ["key_date", new Date(Date.UTC(2020, 1, 29, 12))], ["key_date_before_1970", new Date(Date.UTC(1950, 0, 1))],
    ["key_binary", new Uint8Array([0, 1, 0x7e, 0x7f, 0x80, 0xff, 0, 0]).buffer],
    ["key_binary_empty", new ArrayBuffer(0)],
    ["key_binary_long", prng(7, 40).buffer],
    ["key_array", [1, "a", new Date(0)]], ["key_array_nested", [[1, [2, [3]]], "x", [new Uint8Array([0x80]).buffer]]],
    ["key_array_empty", []],
  ];
}

// ---------------------------------------------------------------- scenario

async function bulkDb() {
  // Enough data to make LevelDB flush its memtable into a table file
  // (.ldb), so records exist in both .log and .ldb.
  const db = await openDb("crush_bulk", 1, (d) => d.createObjectStore("bulk"));
  const unit = "Crush IndexedDB bulk record, compressible text. ";
  for (let i = 0; i < 160; i++) {
    const tx = db.transaction("bulk", "readwrite");
    const value = { n: i, text: `${i}:` + unit.repeat(1200) };
    tx.objectStore("bulk").put(value, i);
    await done(tx);
  }
  RESULT.operations.push({ db: "crush_bulk", store: "bulk", op: "put", label: "bulk_records",
    count: 160, value_shape: "{n: i, text: `${i}:` + 'Crush IndexedDB bulk record, compressible text. '.repeat(1200)}" });
  // Kept open until the page is done: while a connection is open the
  // browser doesn't run its close-time maintenance (Chromium compacts the
  // LevelDB when the last connection closes), so later writes stay in the
  // write-ahead log of an unclean exit (run_generator.py --kill).
  KEEPALIVE.push(db);
}
const KEEPALIVE = [];

async function typesDb() {
  const db = await openDb("crush_types", 1, (d) => {
    d.createObjectStore("values");
    d.createObjectStore("keys");
    const inline = d.createObjectStore("inline", { keyPath: "id" });
    inline.createIndex("by_tag", "tags", { multiEntry: true });
    inline.createIndex("by_email", "email", { unique: true });
    inline.createIndex("by_ab", ["a", "b"]);
    inline.createIndex("by_nested", "meta.score");
    d.createObjectStore("auto", { autoIncrement: true });
    d.createObjectStore("auto_inline", { keyPath: "id", autoIncrement: true });
    d.createObjectStore("compound", { keyPath: ["a", "b"] });
    d.createObjectStore("large");
    // every key type as an index key (index "by_v" on field v)
    d.createObjectStore("index_keys", { keyPath: "id" }).createIndex("by_v", "v");
  });
  const [cases, asyncCases] = await valueCases();
  for (const [label, make] of cases) {
    let value;
    try { value = make(); } catch (e) {
      RESULT.skipped.push({ db: db.name, store: "values", op: "put", label, key: null, error: `${e.name}: ${e.message}` });
      continue;
    }
    await put(db, "values", value, label, label);
  }
  for (const [label, make] of asyncCases) {
    let value;
    try { value = await make(); } catch (e) {
      RESULT.skipped.push({ db: db.name, store: "values", op: "put", label, key: null, error: `${e && e.name}: ${e && e.message}` });
      continue;
    }
    await put(db, "values", value, label, label);
  }
  for (const [label, key] of keyCases()) {
    await put(db, "keys", { label }, key, label);
  }
  let n = 0;
  for (const [label, key] of keyCases()) {
    await put(db, "index_keys", { id: n++, v: key, label }, undefined, `index_${label}`);
  }
  const people = [
    { id: 1, email: "a@example.org", tags: ["red", "blue", "red"], a: 1, b: "x", meta: { score: 10 } },
    { id: "two", email: "b@example.org", tags: ["blue"], a: 1, b: "y", meta: { score: 2.5 } },
    { id: new Date(Date.UTC(2021, 0, 1)), email: "ü@example.org", tags: [], a: 2, b: "x" },
    { id: [3, "three"], email: "c@example.org", tags: "green", a: [1, 2], b: new Uint8Array([0x81]).buffer, meta: { score: "high" } },
    { id: new Uint8Array([0xff, 0x00]).buffer, tags: ["red"], meta: {} },
  ];
  for (const p of people) await put(db, "inline", p, undefined, `inline_${p.email || "no_email"}`);
  for (const v of ["first", "second", { third: 3 }]) await put(db, "auto", v, undefined, `auto_${typeof v}`, "add");
  for (const v of [{ v: "a" }, { v: "b" }, { id: 100, v: "explicit" }, { v: "after explicit" }]) {
    await put(db, "auto_inline", v, undefined, `auto_inline_${v.v}`, "add");
  }
  await put(db, "compound", { a: "x", b: 1, v: "one" }, undefined, "compound_x1");
  await put(db, "compound", { a: "x", b: 2, v: "two" }, undefined, "compound_x2");
  // Large values: compressible (Snappy-wrapped by Chromium), incompressible
  // (stored outside the database by Chromium), and a big Blob.
  await put(db, "large", "Crush IndexedDB compressible fixture text. ".repeat(8000), "compressible_string", "large_compressible_string");
  // 70,000 B: above Chromium's 64 KiB wrap threshold (kIDBWrapThreshold).
  await put(db, "large", { random: prng(42, 70000).buffer }, "incompressible_buffer", "large_incompressible_buffer");
  await put(db, "large", new Blob([prng(99, 20000)], { type: "application/octet-stream" }), "big_blob", "large_blob");
  db.close();
}

async function statesDb() {
  let db = await openDb("crush_states", 1, (d) => {
    d.createObjectStore("live");
    d.createObjectStore("cleared");
    d.createObjectStore("doomed");
    d.createObjectStore("renamed_before");
    d.createObjectStore("indexed", { keyPath: "id" }).createIndex("by_status", "status");
  });
  // A record whose indexed field changes: the old index entry may stay
  // behind in the storage (Chromium keeps it until it is cleaned up).
  await put(db, "indexed", { id: 1, status: "draft" }, undefined, "indexed_v1");
  await put(db, "indexed", { id: 1, status: "sent" }, undefined, "indexed_v2");
  await put(db, "indexed", { id: 2, status: "draft" }, undefined, "indexed_other");
  await del(db, "indexed", 2, "indexed_delete");
  await put(db, "live", "original value", "overwritten", "overwrite_1");
  await put(db, "live", { replaced: true, n: 2 }, "overwritten", "overwrite_2");
  await put(db, "live", "third value", "overwritten", "overwrite_3");
  await put(db, "live", "will be deleted", "deleted", "to_delete");
  await put(db, "live", "stays", "kept", "kept");
  await del(db, "live", "deleted", "delete");
  await put(db, "cleared", "c1", 1, "clear_1");
  await put(db, "cleared", "c2", 2, "clear_2");
  await clearStore(db, "cleared", "clear");
  await put(db, "cleared", "after clear", 3, "after_clear");
  await put(db, "doomed", "in a store that is deleted", "x", "doomed_record");
  await put(db, "renamed_before", "in a renamed store", "y", "renamed_record");
  db.close();
  db = await openDb("crush_states", 3, (d, tx, oldVersion) => {
    d.deleteObjectStore("doomed");
    tx.objectStore("renamed_before").name = "renamed_after";
    const s = d.createObjectStore("added_v3", { keyPath: "k" });
    s.createIndex("idx", "v");
    tx.objectStore("live").createIndex("added_index", "n");
    RESULT.operations.push({ db: "crush_states", op: "upgrade", from: oldVersion, to: 3,
      changes: ["deleteObjectStore doomed", "rename renamed_before -> renamed_after", "createObjectStore added_v3", "createIndex live.added_index"] });
  });
  await put(db, "added_v3", { k: "v3", v: 3 }, undefined, "added_v3_record");
  db.close();
}

async function deletedDb() {
  // Runs before the other databases are written: Chromium flushes its
  // memtable and compacts the deleted database's key range on
  // deleteDatabase, which would move every earlier write out of the .log.
  const db = await openDb("crush_deleted", 1, (d) => d.createObjectStore("gone"));
  await put(db, "gone", "record of a deleted database", "k", "deleted_db_record");
  db.close();
  await req(indexedDB.deleteDatabase("crush_deleted"));
  RESULT.operations.push({ db: "crush_deleted", op: "deleteDatabase" });
}

async function freedDb() {
  // Frees database pages: many small incompressible records over several
  // pages, then most of them deleted in one transaction. An SQLite backend
  // puts the emptied pages on its freelist; the connection stays open
  // (KEEPALIVE) so no close-time vacuum runs before the kill.
  const db = await openDb("crush_freed", 1, (d) => d.createObjectStore("freed"));
  const tx = db.transaction("freed", "readwrite");
  for (let i = 0; i < 600; i++) tx.objectStore("freed").put(prng(1000 + i, 200).buffer, i);
  await done(tx);
  RESULT.operations.push({ db: "crush_freed", store: "freed", op: "put", label: "freed_records",
    count: 600, value_shape: "prng(1000 + i, 200).buffer for key i = 0..599, one transaction" });
  const tx2 = db.transaction("freed", "readwrite");
  tx2.objectStore("freed").delete(IDBKeyRange.bound(100, 500, false, true));
  await done(tx2);
  RESULT.operations.push({ db: "crush_freed", store: "freed", op: "delete_range", label: "freed_delete",
    range: "[100, 500)" });
  KEEPALIVE.push(db);
}

async function readback() {
  const names = indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : ["crush_bulk", "crush_types", "crush_states"];
  for (const name of names.sort()) {
    const db = await openDb(name, undefined, () => {});
    const out = { version: db.version, stores: {} };
    for (const storeName of [...db.objectStoreNames].sort()) {
      const tx = db.transaction(storeName, "readonly");
      const os = tx.objectStore(storeName);
      const s = { keyPath: os.keyPath, autoIncrement: os.autoIncrement, indexes: {}, records: [] };
      for (const idxName of [...os.indexNames].sort()) {
        const idx = os.index(idxName);
        s.indexes[idxName] = { keyPath: idx.keyPath, unique: idx.unique, multiEntry: idx.multiEntry, entries: [] };
      }
      const rows = [];
      await new Promise((resolve, reject) => {
        const c = os.openCursor();
        c.onsuccess = () => {
          const cur = c.result;
          if (!cur) { resolve(); return; }
          rows.push([cur.primaryKey, cur.value]);
          cur.continue();
        };
        c.onerror = () => reject(c.error);
      });
      for (const idxName of Object.keys(s.indexes)) {
        await new Promise((resolve, reject) => {
          const c = os.index(idxName).openKeyCursor();
          c.onsuccess = () => {
            const cur = c.result;
            if (!cur) { resolve(); return; }
            s.indexes[idxName].entries.push([describeKey(cur.key), describeKey(cur.primaryKey)]);
            cur.continue();
          };
          c.onerror = () => reject(c.error);
        });
      }
      await done(tx);
      if (name === "crush_bulk" || name === "crush_freed") {
        s.records = { count: rows.length };
      } else {
        for (const [k, v] of rows) s.records.push([describeKey(k), await describeAll(v)]);
      }
      out.stores[storeName] = s;
    }
    db.close();
    RESULT.readback[name] = out;
  }
}

async function walTail() {
  // Writes right before the report: with --kill the browser stops within
  // milliseconds, before Firefox's idle maintenance (2 s after the last
  // transaction) truncates the WAL, so these transactions stay in the -wal.
  // The read-back above doesn't include them; the operations list does.
  const db = await openDb("crush_states", 3, () => {});
  await put(db, "live", "wal tail, first version", "wal_tail", "wal_tail_v1");
  await put(db, "live", "wal tail, second version", "wal_tail", "wal_tail_v2");
  await put(db, "live", "deleted in the wal tail", "wal_deleted", "wal_tail_to_delete");
  await del(db, "live", "wal_deleted", "wal_tail_delete");
  KEEPALIVE.push(db);
}

async function main() {
  try {
    log("bulk"); await bulkDb();
    log("deleted"); await deletedDb();
    log("types"); await typesDb();
    log("states"); await statesDb();
    log("freed"); await freedDb();
    log("readback"); await readback();
    log("wal tail"); await walTail();
    RESULT.status = "ok";
  } catch (e) {
    RESULT.status = `error: ${e && e.name}: ${e && e.message}\n${e && e.stack}`;
    log(RESULT.status);
  }
  await fetch("/result", { method: "POST", body: JSON.stringify(RESULT, null, 1) });
  log(`done: ${RESULT.status}`);
}

main();
