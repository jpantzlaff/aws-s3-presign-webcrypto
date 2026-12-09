const NEWLINE = '\n'

export interface GetSignedUrlOptions {
  path: string
  query?: Record<string, string | number>
  accessKeyId: string
  secretAccessKey: string
  sessionToken?: string
  method?: 'DELETE' | 'GET' | 'HEAD' | 'POST' | 'PUT'
  region?: string
  expiresIn?: number
  date?: Date
  endpoint?: string
  protocol?: 'http' | 'https'
  service?: string
  body?: string | Uint8Array<ArrayBuffer>
}

export function encodeString(data: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(data)
}

function hex(data: ArrayBuffer): string {
  return Array
    .from(new Uint8Array(data))
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('')
}

export async function sha256(data: string | Uint8Array<ArrayBuffer>): Promise<string> {
  if (typeof data === 'string') {
    data = encodeString(data)
  }
  const digest = await crypto.subtle.digest('SHA-256', data)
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

function getQueryParameters(options: Required<GetSignedUrlOptions>): URLSearchParams {
  const {
    accessKeyId,
    date,
    expiresIn,
    query,
    region,
    service,
    sessionToken
  } = options
  return new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${ymd(date)}/${region}/${service}/aws4_request`,
    'X-Amz-Date': isoDate(date),
    'X-Amz-Expires': expiresIn.toString(),
    'X-Amz-SignedHeaders': 'host',
    ...(sessionToken ? {'X-Amz-Security-Token': sessionToken} : {}),
    ...query
  })
}

async function getCanonicalRequest(
  options: Required<GetSignedUrlOptions>,
  queryParameters: URLSearchParams
): Promise<string> {
  const {body, endpoint, method, path, service} = options
  let hash = 'UNSIGNED-PAYLOAD'
  if (service !== 's3') {
    hash = await sha256(body)
  }
  queryParameters.sort()
  return [
    method, NEWLINE,
    path, NEWLINE,
    queryParameters.toString(), NEWLINE,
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
  queryParameters: URLSearchParams,
  signature: string
): string {
  const {endpoint, path, protocol} = options
  const params = new URLSearchParams(queryParameters)
  params.set('X-Amz-Signature', signature)
  return `${protocol}://${endpoint}${path}?${params}`
}

export async function getSignedUrl(options: GetSignedUrlOptions): Promise<string> {
  const parsedOptions = parseOptions(options)
  const queryParameters = getQueryParameters(parsedOptions)
  const canonicalRequest = await getCanonicalRequest(parsedOptions, queryParameters)
  const signaturePayload = await getSignaturePayload(parsedOptions, canonicalRequest)
  const signatureKey = await getSignatureKey(parsedOptions)
  const signature = await hmacSha256Hex(signatureKey, signaturePayload)
  const url = getUrl(parsedOptions, queryParameters, signature)
  return url
}
