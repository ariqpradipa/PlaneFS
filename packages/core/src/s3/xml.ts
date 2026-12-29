// Exact AWS S3 XML Serializers & Request XML Parser (`fast-xml-parser >= 5.12.2`)
import { XMLParser } from "fast-xml-parser";
import { awsUriEncode } from "./sigv4.js";

export const S3_XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/";

const MAX_S3_XML_BYTES = 8 * 1024 * 1024; // 8 MiB (supports up to 10,000-part CompleteMultipartUpload XML)
const DOCTYPE_OR_ENTITY_RE = /<!\s*(?:DOCTYPE|ENTITY)\b/i;

const xmlParser = new XMLParser({
  ignoreAttributes: true,
  removeNSPrefix: true, // handle prefixed XML namespaces (e.g. <s3:CompleteMultipartUpload>)
  processEntities: false, // disable DTD entity expansion (XXE / Billion Laughs protection)
  htmlEntities: false,
  parseTagValue: false, // keep strings exact (ETags, keys, numbers) so leading zeroes/quotes aren't mangled!
  trimValues: true,
});

/**
 * Single-pass XML 1.0 character & predefined entity decoder.
 * Properly decodes Go `encoding/xml` numeric entities (`&#34;`, `&#39;`, `&#x22;`, etc.)
 * as well as `&quot;`, `&apos;`, `&lt;`, `&gt;`, `&amp;` without ever double-decoding `&amp;#34;`.
 */
export function decodeXmlEntities(input: string): string {
  if (!input.includes("&")) return input;
  return input.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|quot|apos|lt|gt|amp);/gi, (match, ent: string) => {
    const lower = ent.toLowerCase();
    if (lower === "quot") return '"';
    if (lower === "apos") return "'";
    if (lower === "lt") return "<";
    if (lower === "gt") return ">";
    if (lower === "amp") return "&";
    let cp = Number.NaN;
    if (lower.startsWith("#x")) {
      cp = Number.parseInt(lower.slice(2), 16);
    } else if (lower.startsWith("#")) {
      cp = Number.parseInt(lower.slice(1), 10);
    }
    if (Number.isInteger(cp) && cp >= 0x09 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
      return String.fromCodePoint(cp);
    }
    return match;
  });
}

function decodeParsedXmlTree(value: unknown): unknown {
  if (typeof value === "string") return decodeXmlEntities(value);
  if (Array.isArray(value)) return value.map(decodeParsedXmlTree);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = decodeParsedXmlTree(v);
    }
    return out;
  }
  return value;
}

export function parseS3Xml<T = Record<string, any>>(xml: string): T {
  if (xml.length > MAX_S3_XML_BYTES) {
    throw new Error("S3 XML payload exceeds maximum allowed size");
  }
  if (DOCTYPE_OR_ENTITY_RE.test(xml)) {
    throw new Error("XML DOCTYPE/ENTITY declarations are forbidden");
  }
  return decodeParsedXmlTree(xmlParser.parse(xml)) as T;
}

export function xmlEscape(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function encodeKeyForXml(val: string, urlEncode: boolean): string {
  if (!urlEncode) return xmlEscape(val);
  // AWS S3 encoding-type=url leaves '/' unencoded and percent-encodes everything else
  return xmlEscape(awsUriEncode(val, false));
}

export function formatIsoDate(ts: number | Date): string {
  const d = typeof ts === "number" ? new Date(ts) : ts;
  return d.toISOString();
}

export function formatHttpDate(ts: number | Date): string {
  const d = typeof ts === "number" ? new Date(ts) : ts;
  return d.toUTCString();
}

export function quoteEtag(etag: string): string {
  const clean = etag.replace(/^"|"$/g, "");
  return `"${clean}"`;
}

export function buildErrorXml(params: {
  code: string;
  message: string;
  resource?: string;
  bucketName?: string;
  key?: string;
  requestId: string;
  hostId: string;
  extra?: Record<string, string>;
}): string {
  const parts = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<Error>`,
    `<Code>${xmlEscape(params.code)}</Code>`,
    `<Message>${xmlEscape(params.message)}</Message>`,
  ];
  if (params.bucketName) parts.push(`<BucketName>${xmlEscape(params.bucketName)}</BucketName>`);
  if (params.key) parts.push(`<Key>${xmlEscape(params.key)}</Key>`);
  if (params.resource) parts.push(`<Resource>${xmlEscape(params.resource)}</Resource>`);
  if (params.extra) {
    for (const [k, v] of Object.entries(params.extra)) {
      parts.push(`<${k}>${xmlEscape(v)}</${k}>`);
    }
  }
  parts.push(`<RequestId>${xmlEscape(params.requestId)}</RequestId>`);
  parts.push(`<HostId>${xmlEscape(params.hostId)}</HostId>`);
  parts.push(`</Error>`);
  return parts.join("");
}

export function buildListBucketsXml(params: {
  ownerId: string;
  ownerDisplayName: string;
  buckets: Array<{ name: string; createdAt: number }>;
}): string {
  const items = params.buckets
    .map(
      (b) =>
        `<Bucket><Name>${xmlEscape(b.name)}</Name><CreationDate>${formatIsoDate(b.createdAt)}</CreationDate></Bucket>`,
    )
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="${S3_XMLNS}"><Owner><ID>${xmlEscape(params.ownerId)}</ID><DisplayName>${xmlEscape(params.ownerDisplayName)}</DisplayName></Owner><Buckets>${items}</Buckets></ListAllMyBucketsResult>`;
}

export function buildLocationXml(region: string): string {
  if (!region || region === "us-east-1") {
    return `<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="${S3_XMLNS}"/>`;
  }
  return `<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="${S3_XMLNS}">${xmlEscape(region)}</LocationConstraint>`;
}

export function buildListObjectsV2Xml(params: {
  name: string;
  prefix: string;
  delimiter?: string;
  maxKeys: number;
  isTruncated: boolean;
  continuationToken?: string;
  nextContinuationToken?: string;
  startAfter?: string;
  encodingType?: string;
  contents: Array<{
    key: string;
    lastModified: number;
    etag: string;
    size: number;
    storageClass: string;
    ownerId?: string;
    ownerName?: string;
  }>;
  commonPrefixes: string[];
  fetchOwner?: boolean;
}): string {
  const urlEnc = params.encodingType === "url";
  const keyCount = params.contents.length + params.commonPrefixes.length;
  const parts = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<ListBucketResult xmlns="${S3_XMLNS}">`,
    `<Name>${xmlEscape(params.name)}</Name>`,
    `<Prefix>${encodeKeyForXml(params.prefix, urlEnc)}</Prefix>`,
  ];
  if (params.delimiter) parts.push(`<Delimiter>${encodeKeyForXml(params.delimiter, urlEnc)}</Delimiter>`);
  if (params.continuationToken) parts.push(`<ContinuationToken>${xmlEscape(params.continuationToken)}</ContinuationToken>`);
  if (params.nextContinuationToken) {
    parts.push(`<NextContinuationToken>${xmlEscape(params.nextContinuationToken)}</NextContinuationToken>`);
  }
  if (params.startAfter) parts.push(`<StartAfter>${encodeKeyForXml(params.startAfter, urlEnc)}</StartAfter>`);
  if (urlEnc) parts.push(`<EncodingType>url</EncodingType>`);
  parts.push(`<KeyCount>${keyCount}</KeyCount>`);
  parts.push(`<MaxKeys>${params.maxKeys}</MaxKeys>`);
  parts.push(`<IsTruncated>${params.isTruncated ? "true" : "false"}</IsTruncated>`);

  for (const obj of params.contents) {
    parts.push(`<Contents>`);
    parts.push(`<Key>${encodeKeyForXml(obj.key, urlEnc)}</Key>`);
    parts.push(`<LastModified>${formatIsoDate(obj.lastModified)}</LastModified>`);
    parts.push(`<ETag>${xmlEscape(quoteEtag(obj.etag))}</ETag>`);
    parts.push(`<Size>${obj.size}</Size>`);
    parts.push(`<StorageClass>${xmlEscape(obj.storageClass || "STANDARD")}</StorageClass>`);
    if (params.fetchOwner && obj.ownerId) {
      parts.push(`<Owner><ID>${xmlEscape(obj.ownerId)}</ID><DisplayName>${xmlEscape(obj.ownerName ?? obj.ownerId)}</DisplayName></Owner>`);
    }
    parts.push(`</Contents>`);
  }
  for (const cp of params.commonPrefixes) {
    parts.push(`<CommonPrefixes><Prefix>${encodeKeyForXml(cp, urlEnc)}</Prefix></CommonPrefixes>`);
  }
  parts.push(`</ListBucketResult>`);
  return parts.join("");
}

export function buildListObjectsV1Xml(params: {
  name: string;
  prefix: string;
  marker: string;
  nextMarker?: string;
  delimiter?: string;
  maxKeys: number;
  isTruncated: boolean;
  encodingType?: string;
  contents: Array<{
    key: string;
    lastModified: number;
    etag: string;
    size: number;
    storageClass: string;
    ownerId: string;
    ownerName: string;
  }>;
  commonPrefixes: string[];
}): string {
  const urlEnc = params.encodingType === "url";
  const parts = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<ListBucketResult xmlns="${S3_XMLNS}">`,
    `<Name>${xmlEscape(params.name)}</Name>`,
    `<Prefix>${encodeKeyForXml(params.prefix, urlEnc)}</Prefix>`,
    `<Marker>${encodeKeyForXml(params.marker, urlEnc)}</Marker>`,
  ];
  if (params.delimiter) parts.push(`<Delimiter>${encodeKeyForXml(params.delimiter, urlEnc)}</Delimiter>`);
  if (params.nextMarker && params.isTruncated && params.delimiter) {
    parts.push(`<NextMarker>${encodeKeyForXml(params.nextMarker, urlEnc)}</NextMarker>`);
  }
  if (urlEnc) parts.push(`<EncodingType>url</EncodingType>`);
  parts.push(`<MaxKeys>${params.maxKeys}</MaxKeys>`);
  parts.push(`<IsTruncated>${params.isTruncated ? "true" : "false"}</IsTruncated>`);

  for (const obj of params.contents) {
    parts.push(`<Contents>`);
    parts.push(`<Key>${encodeKeyForXml(obj.key, urlEnc)}</Key>`);
    parts.push(`<LastModified>${formatIsoDate(obj.lastModified)}</LastModified>`);
    parts.push(`<ETag>${xmlEscape(quoteEtag(obj.etag))}</ETag>`);
    parts.push(`<Size>${obj.size}</Size>`);
    parts.push(`<StorageClass>${xmlEscape(obj.storageClass || "STANDARD")}</StorageClass>`);
    parts.push(`<Owner><ID>${xmlEscape(obj.ownerId)}</ID><DisplayName>${xmlEscape(obj.ownerName)}</DisplayName></Owner>`);
    parts.push(`</Contents>`);
  }
  for (const cp of params.commonPrefixes) {
    parts.push(`<CommonPrefixes><Prefix>${encodeKeyForXml(cp, urlEnc)}</Prefix></CommonPrefixes>`);
  }
  parts.push(`</ListBucketResult>`);
  return parts.join("");
}

export function buildDeleteResultXml(params: {
  deleted: Array<{ key: string; versionId?: string; deleteMarker?: boolean; deleteMarkerVersionId?: string }>;
  errors: Array<{ key: string; code: string; message: string }>;
  quiet: boolean;
}): string {
  const parts = [`<?xml version="1.0" encoding="UTF-8"?>`, `<DeleteResult xmlns="${S3_XMLNS}">`];
  if (!params.quiet) {
    for (const d of params.deleted) {
      parts.push(`<Deleted><Key>${xmlEscape(d.key)}</Key>`);
      if (d.versionId) parts.push(`<VersionId>${xmlEscape(d.versionId)}</VersionId>`);
      if (d.deleteMarker) parts.push(`<DeleteMarker>true</DeleteMarker>`);
      if (d.deleteMarkerVersionId) parts.push(`<DeleteMarkerVersionId>${xmlEscape(d.deleteMarkerVersionId)}</DeleteMarkerVersionId>`);
      parts.push(`</Deleted>`);
    }
  }
  for (const e of params.errors) {
    parts.push(`<Error><Key>${xmlEscape(e.key)}</Key><Code>${xmlEscape(e.code)}</Code><Message>${xmlEscape(e.message)}</Message></Error>`);
  }
  parts.push(`</DeleteResult>`);
  return parts.join("");
}

export function buildCopyObjectResultXml(etag: string, lastModified: number): string {
  return `<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult xmlns="${S3_XMLNS}"><ETag>${xmlEscape(quoteEtag(etag))}</ETag><LastModified>${formatIsoDate(lastModified)}</LastModified></CopyObjectResult>`;
}

export function buildCopyPartResultXml(etag: string, lastModified: number): string {
  return `<?xml version="1.0" encoding="UTF-8"?><CopyPartResult xmlns="${S3_XMLNS}"><ETag>${xmlEscape(quoteEtag(etag))}</ETag><LastModified>${formatIsoDate(lastModified)}</LastModified></CopyPartResult>`;
}

export function buildInitiateMultipartXml(bucket: string, key: string, uploadId: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult xmlns="${S3_XMLNS}"><Bucket>${xmlEscape(bucket)}</Bucket><Key>${xmlEscape(key)}</Key><UploadId>${xmlEscape(uploadId)}</UploadId></InitiateMultipartUploadResult>`;
}

export function buildCompleteMultipartXml(params: {
  location: string;
  bucket: string;
  key: string;
  etag: string;
  checksums?: Record<string, string>;
  checksumType?: string | null;
}): string {
  const parts = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<CompleteMultipartUploadResult xmlns="${S3_XMLNS}">`,
    `<Location>${xmlEscape(params.location)}</Location>`,
    `<Bucket>${xmlEscape(params.bucket)}</Bucket>`,
    `<Key>${xmlEscape(params.key)}</Key>`,
    `<ETag>${xmlEscape(quoteEtag(params.etag))}</ETag>`,
  ];
  if (params.checksums) {
    if (params.checksums.CRC32) parts.push(`<ChecksumCRC32>${xmlEscape(params.checksums.CRC32)}</ChecksumCRC32>`);
    if (params.checksums.CRC32C) parts.push(`<ChecksumCRC32C>${xmlEscape(params.checksums.CRC32C)}</ChecksumCRC32C>`);
    if (params.checksums.CRC64NVME) parts.push(`<ChecksumCRC64NVME>${xmlEscape(params.checksums.CRC64NVME)}</ChecksumCRC64NVME>`);
    if (params.checksums.SHA1) parts.push(`<ChecksumSHA1>${xmlEscape(params.checksums.SHA1)}</ChecksumSHA1>`);
    if (params.checksums.SHA256) parts.push(`<ChecksumSHA256>${xmlEscape(params.checksums.SHA256)}</ChecksumSHA256>`);
  }
  if (params.checksumType) parts.push(`<ChecksumType>${xmlEscape(params.checksumType)}</ChecksumType>`);
  parts.push(`</CompleteMultipartUploadResult>`);
  return parts.join("");
}

export function buildListPartsXml(params: {
  bucket: string;
  key: string;
  uploadId: string;
  partNumberMarker: number;
  nextPartNumberMarker: number;
  maxParts: number;
  isTruncated: boolean;
  parts: Array<{ partNumber: number; lastModified: number; etag: string; size: number }>;
}): string {
  const out = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<ListPartsResult xmlns="${S3_XMLNS}">`,
    `<Bucket>${xmlEscape(params.bucket)}</Bucket>`,
    `<Key>${xmlEscape(params.key)}</Key>`,
    `<UploadId>${xmlEscape(params.uploadId)}</UploadId>`,
    `<StorageClass>STANDARD</StorageClass>`,
    `<PartNumberMarker>${params.partNumberMarker}</PartNumberMarker>`,
    `<NextPartNumberMarker>${params.nextPartNumberMarker}</NextPartNumberMarker>`,
    `<MaxParts>${params.maxParts}</MaxParts>`,
    `<IsTruncated>${params.isTruncated ? "true" : "false"}</IsTruncated>`,
  ];
  for (const p of params.parts) {
    out.push(
      `<Part><PartNumber>${p.partNumber}</PartNumber><LastModified>${formatIsoDate(p.lastModified)}</LastModified><ETag>${xmlEscape(quoteEtag(p.etag))}</ETag><Size>${p.size}</Size></Part>`,
    );
  }
  out.push(`</ListPartsResult>`);
  return out.join("");
}

export function buildListMultipartUploadsXml(params: {
  bucket: string;
  prefix: string;
  delimiter?: string;
  maxUploads: number;
  isTruncated: boolean;
  uploads: Array<{ key: string; uploadId: string; initiated: number }>;
}): string {
  const out = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<ListMultipartUploadsResult xmlns="${S3_XMLNS}">`,
    `<Bucket>${xmlEscape(params.bucket)}</Bucket>`,
    `<Prefix>${xmlEscape(params.prefix)}</Prefix>`,
  ];
  if (params.delimiter) out.push(`<Delimiter>${xmlEscape(params.delimiter)}</Delimiter>`);
  out.push(`<MaxUploads>${params.maxUploads}</MaxUploads>`);
  out.push(`<IsTruncated>${params.isTruncated ? "true" : "false"}</IsTruncated>`);
  for (const u of params.uploads) {
    out.push(
      `<Upload><Key>${xmlEscape(u.key)}</Key><UploadId>${xmlEscape(u.uploadId)}</UploadId><StorageClass>STANDARD</StorageClass><Initiated>${formatIsoDate(u.initiated)}</Initiated></Upload>`,
    );
  }
  out.push(`</ListMultipartUploadsResult>`);
  return out.join("");
}

export function buildTaggingXml(tags: Record<string, string>): string {
  const items = Object.entries(tags)
    .map(([k, v]) => `<Tag><Key>${xmlEscape(k)}</Key><Value>${xmlEscape(v)}</Value></Tag>`)
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><Tagging xmlns="${S3_XMLNS}"><TagSet>${items}</TagSet></Tagging>`;
}

export function buildVersioningXml(status: string): string {
  if (status === "enabled") {
    return `<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="${S3_XMLNS}"><Status>Enabled</Status></VersioningConfiguration>`;
  }
  if (status === "suspended") {
    return `<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="${S3_XMLNS}"><Status>Suspended</Status></VersioningConfiguration>`;
  }
  return `<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="${S3_XMLNS}"/>`;
}

export function buildListObjectVersionsXml(params: {
  name: string;
  prefix: string;
  maxKeys: number;
  isTruncated: boolean;
  versions: Array<{
    key: string;
    versionId: string;
    isLatest: boolean;
    isDeleteMarker: boolean;
    lastModified: number;
    etag: string;
    size: number;
  }>;
}): string {
  const out = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<ListVersionsResult xmlns="${S3_XMLNS}">`,
    `<Name>${xmlEscape(params.name)}</Name>`,
    `<Prefix>${xmlEscape(params.prefix)}</Prefix>`,
    `<MaxKeys>${params.maxKeys}</MaxKeys>`,
    `<IsTruncated>${params.isTruncated ? "true" : "false"}</IsTruncated>`,
  ];
  for (const v of params.versions) {
    if (v.isDeleteMarker) {
      out.push(
        `<DeleteMarker><Key>${xmlEscape(v.key)}</Key><VersionId>${xmlEscape(v.versionId)}</VersionId><IsLatest>${v.isLatest ? "true" : "false"}</IsLatest><LastModified>${formatIsoDate(v.lastModified)}</LastModified></DeleteMarker>`,
      );
    } else {
      out.push(
        `<Version><Key>${xmlEscape(v.key)}</Key><VersionId>${xmlEscape(v.versionId)}</VersionId><IsLatest>${v.isLatest ? "true" : "false"}</IsLatest><LastModified>${formatIsoDate(v.lastModified)}</LastModified><ETag>${xmlEscape(quoteEtag(v.etag))}</ETag><Size>${v.size}</Size><StorageClass>STANDARD</StorageClass></Version>`,
      );
    }
  }
  out.push(`</ListVersionsResult>`);
  return out.join("");
}

export function buildAclShimXml(ownerId: string, ownerName: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?><AccessControlPolicy xmlns="${S3_XMLNS}"><Owner><ID>${xmlEscape(ownerId)}</ID><DisplayName>${xmlEscape(ownerName)}</DisplayName></Owner><AccessControlList><Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>${xmlEscape(ownerId)}</ID><DisplayName>${xmlEscape(ownerName)}</DisplayName></Grantee><Permission>FULL_CONTROL</Permission></Grant></AccessControlList></AccessControlPolicy>`;
}
