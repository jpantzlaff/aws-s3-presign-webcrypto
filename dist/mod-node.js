/// <reference types="./mod.d.ts" />
const crypto = require("crypto").webcrypto;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// mod.ts
var mod_exports = {};
__export(mod_exports, {
  encodeString: () => encodeString,
  getSignedUrl: () => getSignedUrl,
  hmacSha256Hex: () => hmacSha256Hex,
  sha256: () => sha256
});
module.exports = __toCommonJS(mod_exports);
var NEWLINE = "\n";
function encodeString(data) {
  return new TextEncoder().encode(data);
}
function hex(data) {
  return Array.from(new Uint8Array(data)).map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function sha256(data) {
  if (typeof data === "string") {
    data = encodeString(data);
  }
  const digest = await crypto.subtle.digest("SHA-256", data);
  return hex(digest);
}
async function hmacSha256(keyData, data) {
  const algorithm = {
    name: "HMAC",
    hash: "SHA-256"
  };
  const key = await crypto.subtle.importKey(
    "raw",
    keyData,
    algorithm,
    false,
    ["sign"]
  );
  return crypto.subtle.sign(
    algorithm,
    key,
    encodeString(data)
  );
}
async function hmacSha256Hex(key, data) {
  const signature = await hmacSha256(key, data);
  return hex(signature);
}
function ymd(date) {
  return date.toISOString().substring(0, 10).replace(/[^\d]/g, "");
}
function isoDate(date) {
  return `${date.toISOString().substring(0, 19).replace(/[^\dT]/g, "")}Z`;
}
function encodeRFC3986URIComponent(text) {
  return encodeURIComponent(text).replace(
    /[!'()*]/g,
    (x) => `%${x.charCodeAt(0).toString(16).toUpperCase()}`
  );
}
function uriEncodePath(path) {
  const parts = path.split("/");
  return parts.map(encodeRFC3986URIComponent).join("/");
}
function parseOptions(provided) {
  const path = uriEncodePath(
    `/${provided.path}`.replace(/\/\//g, "/")
  );
  return {
    method: "GET",
    region: "us-east-1",
    expiresIn: 86400,
    date: /* @__PURE__ */ new Date(),
    sessionToken: "",
    endpoint: "s3.amazonaws.com",
    query: {},
    protocol: "https",
    service: "s3",
    body: "",
    ...provided,
    path
  };
}
function getQueryParameters(options) {
  const {
    accessKeyId,
    date,
    expiresIn,
    query,
    region,
    service,
    sessionToken
  } = options;
  return new URLSearchParams({
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${accessKeyId}/${ymd(date)}/${region}/${service}/aws4_request`,
    "X-Amz-Date": isoDate(date),
    "X-Amz-Expires": expiresIn.toString(),
    "X-Amz-SignedHeaders": "host",
    ...sessionToken ? { "X-Amz-Security-Token": sessionToken } : {},
    ...query
  });
}
async function getCanonicalRequest(options, queryParameters) {
  const { body, endpoint, method, path, service } = options;
  let hash = "UNSIGNED-PAYLOAD";
  if (service !== "s3") {
    hash = await sha256(body);
  }
  queryParameters.sort();
  return [
    method,
    NEWLINE,
    path,
    NEWLINE,
    queryParameters.toString(),
    NEWLINE,
    `host:${endpoint}`,
    NEWLINE,
    NEWLINE,
    "host",
    NEWLINE,
    hash
  ].join("");
}
async function getSignaturePayload(options, payload) {
  const { date, region, service } = options;
  return [
    "AWS4-HMAC-SHA256",
    NEWLINE,
    isoDate(date),
    NEWLINE,
    `${ymd(date)}/${region}/${service}/aws4_request`,
    NEWLINE,
    await sha256(payload)
  ].join("");
}
async function getSignatureKey(options) {
  const { date, region, secretAccessKey, service } = options;
  let key = encodeString(`AWS4${secretAccessKey}`).buffer;
  const components = [
    ymd(date),
    region,
    service,
    "aws4_request"
  ];
  for (const component of components) {
    key = await hmacSha256(key, component);
  }
  return key;
}
function getUrl(options, queryParameters, signature) {
  const { endpoint, path, protocol } = options;
  const params = new URLSearchParams(queryParameters);
  params.set("X-Amz-Signature", signature);
  return `${protocol}://${endpoint}${path}?${params}`;
}
async function getSignedUrl(options) {
  const parsedOptions = parseOptions(options);
  const queryParameters = getQueryParameters(parsedOptions);
  const canonicalRequest = await getCanonicalRequest(parsedOptions, queryParameters);
  const signaturePayload = await getSignaturePayload(parsedOptions, canonicalRequest);
  const signatureKey = await getSignatureKey(parsedOptions);
  const signature = await hmacSha256Hex(signatureKey, signaturePayload);
  const url = getUrl(parsedOptions, queryParameters, signature);
  return url;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  encodeString,
  getSignedUrl,
  hmacSha256Hex,
  sha256
});
