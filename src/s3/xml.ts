import type { ListManifestsResult } from "../manifest/store";
import { encodeRfc3986 } from "./sigv4";

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function encodeS3UrlValue(value: string): string {
  return value
    .split("/")
    .map((seg) => encodeRfc3986(seg))
    .join("/");
}

function formatListValue(value: string, encodingType?: "url"): string {
  return escapeXml(encodingType === "url" ? encodeS3UrlValue(value) : value);
}

export function s3ErrorXml(code: string, message: string, resource = ""): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    "<Error>",
    `  <Code>${escapeXml(code)}</Code>`,
    `  <Message>${escapeXml(message)}</Message>`,
    resource ? `  <Resource>${escapeXml(resource)}</Resource>` : "",
    "</Error>",
  ]
    .filter(Boolean)
    .join("\n");
}

export function bucketLocationXml(region = ""): string {
  if (!region || region === "us-east-1") {
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>',
    ].join("\n");
  }
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">${escapeXml(region)}</LocationConstraint>`,
  ].join("\n");
}

export function listObjectsV2Xml(
  result: ListManifestsResult,
  opts: { maxKeys: number; continuationToken?: string; encodingType?: "url" },
): string {
  const enc = opts.encodingType;
  const keyCount = result.manifests.length + result.commonPrefixes.length;
  const contentsXml = result.manifests
    .map((m) =>
      [
        "  <Contents>",
        `    <Key>${formatListValue(m.key, enc)}</Key>`,
        `    <LastModified>${new Date(m.createdAtMs).toISOString()}</LastModified>`,
        `    <ETag>${escapeXml(m.etag)}</ETag>`,
        `    <Size>${m.sizeBytes}</Size>`,
        "    <StorageClass>STANDARD</StorageClass>",
        "  </Contents>",
      ].join("\n"),
    )
    .join("\n");

  const commonPrefixesXml = result.commonPrefixes
    .map((p) =>
      [
        "  <CommonPrefixes>",
        `    <Prefix>${formatListValue(p, enc)}</Prefix>`,
        "  </CommonPrefixes>",
      ].join("\n"),
    )
    .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
    `  <Name>${escapeXml(result.bucket)}</Name>`,
    `  <Prefix>${formatListValue(result.prefix, enc)}</Prefix>`,
    result.delimiter ? `  <Delimiter>${formatListValue(result.delimiter, enc)}</Delimiter>` : "",
    opts.continuationToken
      ? `  <ContinuationToken>${escapeXml(opts.continuationToken)}</ContinuationToken>`
      : "",
    enc === "url" ? "  <EncodingType>url</EncodingType>" : "",
    `  <KeyCount>${keyCount}</KeyCount>`,
    `  <MaxKeys>${opts.maxKeys}</MaxKeys>`,
    `  <IsTruncated>${result.isTruncated ? "true" : "false"}</IsTruncated>`,
    result.nextContinuationToken
      ? `  <NextContinuationToken>${escapeXml(result.nextContinuationToken)}</NextContinuationToken>`
      : "",
    contentsXml,
    commonPrefixesXml,
    "</ListBucketResult>",
  ]
    .filter(Boolean)
    .join("\n");
}

export function listObjectsV1Xml(
  result: ListManifestsResult,
  opts: { maxKeys: number; marker?: string; nextMarker?: string; encodingType?: "url" },
): string {
  const enc = opts.encodingType;
  const contentsXml = result.manifests
    .map((m) =>
      [
        "  <Contents>",
        `    <Key>${formatListValue(m.key, enc)}</Key>`,
        `    <LastModified>${new Date(m.createdAtMs).toISOString()}</LastModified>`,
        `    <ETag>${escapeXml(m.etag)}</ETag>`,
        `    <Size>${m.sizeBytes}</Size>`,
        "    <StorageClass>STANDARD</StorageClass>",
        "  </Contents>",
      ].join("\n"),
    )
    .join("\n");

  const commonPrefixesXml = result.commonPrefixes
    .map((p) =>
      [
        "  <CommonPrefixes>",
        `    <Prefix>${formatListValue(p, enc)}</Prefix>`,
        "  </CommonPrefixes>",
      ].join("\n"),
    )
    .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
    `  <Name>${escapeXml(result.bucket)}</Name>`,
    `  <Prefix>${formatListValue(result.prefix, enc)}</Prefix>`,
    opts.marker ? `  <Marker>${formatListValue(opts.marker, enc)}</Marker>` : "  <Marker></Marker>",
    result.delimiter ? `  <Delimiter>${formatListValue(result.delimiter, enc)}</Delimiter>` : "",
    enc === "url" ? "  <EncodingType>url</EncodingType>" : "",
    `  <MaxKeys>${opts.maxKeys}</MaxKeys>`,
    `  <IsTruncated>${result.isTruncated ? "true" : "false"}</IsTruncated>`,
    result.isTruncated && opts.nextMarker
      ? `  <NextMarker>${formatListValue(opts.nextMarker, enc)}</NextMarker>`
      : "",
    contentsXml,
    commonPrefixesXml,
    "</ListBucketResult>",
  ]
    .filter(Boolean)
    .join("\n");
}

export function initiateMultipartUploadXml(
  bucket: string,
  key: string,
  uploadId: string,
): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
    `  <Bucket>${escapeXml(bucket)}</Bucket>`,
    `  <Key>${escapeXml(key)}</Key>`,
    `  <UploadId>${escapeXml(uploadId)}</UploadId>`,
    "</InitiateMultipartUploadResult>",
  ].join("\n");
}

export function completeMultipartUploadXml(input: {
  location: string;
  bucket: string;
  key: string;
  etag: string;
}): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
    `  <Location>${escapeXml(input.location)}</Location>`,
    `  <Bucket>${escapeXml(input.bucket)}</Bucket>`,
    `  <Key>${escapeXml(input.key)}</Key>`,
    `  <ETag>${escapeXml(input.etag)}</ETag>`,
    "</CompleteMultipartUploadResult>",
  ].join("\n");
}

export function deleteObjectsXml(deletedKeys: string[]): string {
  const entries = deletedKeys
    .map((k) => `  <Deleted><Key>${escapeXml(k)}</Key></Deleted>`)
    .join("\n");
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
    entries,
    "</DeleteResult>",
  ].join("\n");
}

export function parseCompleteMultipartParts(
  xml: string,
): Array<{ partNumber: number; etag: string }> {
  const parts: Array<{ partNumber: number; etag: string }> = [];
  const partRe = /<Part>([\s\S]*?)<\/Part>/gi;
  let match: RegExpExecArray | null;
  while ((match = partRe.exec(xml)) !== null) {
    const body = match[1];
    const numMatch = /<PartNumber>\s*(\d+)\s*<\/PartNumber>/i.exec(body);
    const etagMatch = /<ETag>\s*([^<]+?)\s*<\/ETag>/i.exec(body);
    if (!numMatch || !etagMatch) {
      throw new Error("Malformed CompleteMultipartUpload Part XML");
    }
    parts.push({
      partNumber: Number(numMatch[1]),
      etag: unescapeXml(etagMatch[1].trim()),
    });
  }
  return parts;
}

export function parseDeleteObjectsKeys(xml: string): string[] {
  const keys: string[] = [];
  const keyRe = /<Object>[\s\S]*?<Key>\s*([^<]+?)\s*<\/Key>[\s\S]*?<\/Object>/gi;
  let match: RegExpExecArray | null;
  while ((match = keyRe.exec(xml)) !== null) {
    keys.push(unescapeXml(match[1].trim()));
  }
  return keys;
}

export function parseDeleteObjectsRequest(xml: string): { keys: string[]; quiet: boolean } {
  const quiet = /<Quiet>\s*true\s*<\/Quiet>/i.test(xml);
  return { keys: parseDeleteObjectsKeys(xml), quiet };
}

function unescapeXml(value: string): string {
  return value
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) =>
      String.fromCodePoint(Number.parseInt(hex, 16)),
    )
    .replace(/&#(\d+);/g, (_m, dec: string) => String.fromCodePoint(Number.parseInt(dec, 10)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}
