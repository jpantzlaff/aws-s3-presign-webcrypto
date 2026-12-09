const NEWLINE = '\n'

export interface GetSignedUrlOptions {
  /**
   * Obtained from your AWS session or STS credentials.
   */
  accessKeyId: string
  /**
   * The path to the resource, akin to `pathname` from the `URL` API.
   * Do not include the hostname; this should be set in `endpoint` if needed.
   */
  path: string
  /**
   * Obtained from your AWS session or STS credentials.
   */
  secretAccessKey: string
  /**
   * The body you intend to send in the request.
   * Only relevant for `POST` and `PUT` requests to services other than S3.
   * Can be omitted if the body will be empty.
   * In Node.js, a `Buffer` can also be passed.
   */
  body?: string | Uint8Array
  /**
   * @deprecated
   * Forces a creation date other than `Date.now`. Only used for testing.
   */
  date?: Date
  /**
   * The root URL of the service. Defaults to `s3.amazonaws.com`.
   * Only needed for non-S3 requests or unusual cases.
   */
  endpoint?: string
  /**
   * How long the presigned URL should be valid for, in seconds.
   * Note that if the `secretAccessKey` is valid for less time
   * than this, the shorter expiration period will apply.
   * Defaults to `86400` (1 day).
   */
  expiresIn?: number
  /**
   * The HTTP request method. Defaults to `GET`.
   */
  method?: 'DELETE' | 'GET' | 'HEAD' | 'POST' | 'PUT'
  /**
   * The request protocol. Defaults to `https`.
   */
  protocol?: 'http' | 'https'
  /**
   * Additional query parameters that should be set on the URL.
   * Provide unencoded names and values.
   */
  query?: Record<string, string | number>
  /**
   * Defaults to `us-east-1`.
   */
  region?: string
  /**
   * The service that the request is being signed for.
   * Defaults to `s3`; for other services, this must be provided.
   */
  service?: string
  /**
   * Needed if the signing credentials were issued by STS.
   */
  sessionToken?: string
}

/** Encodes a string as UTF-8 bytes backed by a new ArrayBuffer. */
export function encodeString(data: string): ReturnType<Uint8ArrayConstructor['of']> {
  return new TextEncoder().encode(data)
}

function hex(data: ArrayBuffer): string {
  return Array
    .from(new Uint8Array(data))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')
}

export async function sha256(data: string | Uint8Array): Promise<string> {
  // Web Crypto does not accept views backed by SharedArrayBuffer.
  let bytes: Uint8Array<ArrayBuffer>
  if (typeof data === 'string') {
    bytes = encodeString(data)
  } else if (data.buffer instanceof ArrayBuffer) {
    bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  } else {
    bytes = new Uint8Array(data)
  }
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return hex(digest)
}

async function hmacSha256(keyData: ArrayBuffer, data: string): Promise<ArrayBuffer> {
  const algorithm = {
    name: 'HMAC',
    hash: 'SHA-256'
  }
  const key = await crypto.subtle.importKey(
    'raw',
    keyData,
    algorithm,
    false,
    ['sign']
  )
  return crypto.subtle.sign(
    algorithm,
    key,
    encodeString(data)
  )
}

export async function hmacSha256Hex(key: ArrayBuffer, data: string): Promise<string> {
  const signature = await hmacSha256(key, data)
  return hex(signature)
}

function ymd(date: Date): string {
  return date.toISOString().substring(0, 10).replace(/[^\d]/g, '')
}

function isoDate(date: Date): string {
  return `${date.toISOString().substring(0, 19).replace(/[^\dT]/g, '')}Z`
}

function encodeRFC3986URIComponent(text: string) {
  return encodeURIComponent(text).replace(
    /[!'()*]/g,
    (x) => `%${x.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function uriEncodePath(path: string): string {
  const parts = path.split('/')
  return parts.map(encodeRFC3986URIComponent).join('/')
}

function parseOptions(provided: GetSignedUrlOptions): Required<GetSignedUrlOptions> {
  const path = uriEncodePath(
    `/${provided.path}`.replace(/\/\//g, '/')
  )
  return {
    method: 'GET',
    region: 'us-east-1',
    expiresIn: 86400,
    date: new Date(),
    sessionToken: '',
    endpoint: 's3.amazonaws.com',
    query: {},
    protocol: 'https',
    service: 's3',
    body: '',
    ...provided,
    path
  }
}

function getCanonicalQueryString(options: Required<GetSignedUrlOptions>): string {
  const {
    accessKeyId,
    date,
    expiresIn,
    query,
    region,
    service,
    sessionToken
  } = options
  const parameters: Record<string, string | number> = {
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${ymd(date)}/${region}/${service}/aws4_request`,
    'X-Amz-Date': isoDate(date),
    'X-Amz-Expires': expiresIn.toString(),
    'X-Amz-SignedHeaders': 'host',
    ...(sessionToken ? {'X-Amz-Security-Token': sessionToken} : {}),
    ...query
  }
  delete parameters['X-Amz-Signature']
  return Object.entries(parameters)
    .map(([name, value]) => ({
      name: encodeRFC3986URIComponent(name),
      value: encodeRFC3986URIComponent(String(value)),
    }))
    .sort(sortByProperty('name'))
    .map(({name, value}) => `${name}=${value}`)
    .join('&')
}

function sortByProperty<T extends Record<string, unknown>>(propName: keyof T) {
  return (a: T, b: T): number => {
    if (a[propName] === b[propName]) {
      return 0
    }
    if (a[propName] > b[propName]) {
      return 1
    }
    return -1
  }
}

async function getCanonicalRequest(
  options: Required<GetSignedUrlOptions>,
  canonicalQuery: string
): Promise<string> {
  const {body, endpoint, method, path, service} = options
  let hash = 'UNSIGNED-PAYLOAD'
  if (service !== 's3') {
    hash = await sha256(body)
  }
  return [
    method, NEWLINE,
    path, NEWLINE,
    canonicalQuery, NEWLINE,
    `host:${endpoint}`, NEWLINE,
    NEWLINE,
    'host', NEWLINE,
    hash
  ].join('')
}

async function getSignaturePayload(
  options: Required<GetSignedUrlOptions>,
  payload: string
): Promise<string> {
  const {date, region, service} = options
  return [
    'AWS4-HMAC-SHA256', NEWLINE,
    isoDate(date), NEWLINE,
    `${ymd(date)}/${region}/${service}/aws4_request`, NEWLINE,
    await sha256(payload)
  ].join('')
}

async function getSignatureKey(options: Required<GetSignedUrlOptions>): Promise<ArrayBuffer> {
  const {date, region, secretAccessKey, service} = options
  let key = encodeString(`AWS4${secretAccessKey}`).buffer
  const components = [
    ymd(date),
    region,
    service,
    'aws4_request'
  ]
  for (const component of components) {
    key = await hmacSha256(key, component)
  }
  return key
}

function getUrl(
  options: Required<GetSignedUrlOptions>,
  canonicalQuery: string,
  signature: string
): string {
  const {endpoint, path, protocol} = options
  return `${protocol}://${endpoint}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`
}

export async function getSignedUrl(options: GetSignedUrlOptions): Promise<string> {
  const parsedOptions = parseOptions(options)
  const canonicalQuery = getCanonicalQueryString(parsedOptions)
  const canonicalRequest = await getCanonicalRequest(parsedOptions, canonicalQuery)
  const signaturePayload = await getSignaturePayload(parsedOptions, canonicalRequest)
  const signatureKey = await getSignatureKey(parsedOptions)
  const signature = await hmacSha256Hex(signatureKey, signaturePayload)
  const url = getUrl(parsedOptions, canonicalQuery, signature)
  return url
}
