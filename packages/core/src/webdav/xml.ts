// Hardened RFC 4918 / RFC 4331 / RFC 5397 / RFC 8144 WebDAV XML Parser & Serializers
// Security controls:
// - Hard 64 KiB XML request body cap (-> 413 Payload Too Large)
// - Pre-rejection of <!DOCTYPE and <!ENTITY declarations (-> 400 Bad Request, zero XXE / Billion Laughs)
// - fast-xml-parser with processEntities: false + strict XMLValidator syntax check
// - Full XML Namespaces 1.0 resolution (DAV:, urn:schemas-microsoft-com:, and custom dead property namespaces)
// - Strict RFC 3986 per-segment <D:href> encoding (trailing '/' on collections, none on files)

import { XMLParser, XMLValidator } from "fast-xml-parser";
import { formatHttpDate, formatIsoDate, xmlEscape } from "../s3/xml.js";

export const DAV_NS = "DAV:";
export const MS_NS = "urn:schemas-microsoft-com:";
export const MAX_WEBDAV_XML_BYTES = 65_536; // 64 KiB
export const MAX_LOCK_OWNER_XML_BYTES = 2_048; // 2 KiB

const DOCTYPE_OR_ENTITY_RE = /<!\s*(?:DOCTYPE|ENTITY)\b/i;
const VALID_XML_NCNAME_RE = /^[A-Za-z_][A-Za-z0-9._-]*$/;

const orderedXmlParser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  preserveOrder: true,
  processEntities: false,
  htmlEntities: false,
  parseTagValue: false,
  trimValues: false,
  allowBooleanAttributes: true,
  ignoreDeclaration: true,
  ignorePiTags: true,
  commentPropName: "#comment",
});

export interface XmlElement {
  ns: string;
  localName: string;
  rawName: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  text: string;
  innerXml: string;
}

export interface PropNameRef {
  ns: string;
  name: string;
}

export type ParsedPropfindRequest =
  | { ok: true; mode: "allprop"; props: PropNameRef[]; include: PropNameRef[] }
  | { ok: true; mode: "propname"; props: PropNameRef[]; include: PropNameRef[] }
  | { ok: true; mode: "prop"; props: PropNameRef[]; include: PropNameRef[] }
  | { ok: false; status: 400; reason: string };

export interface ProppatchInstruction {
  op: "set" | "remove";
  ns: string;
  name: string;
  text: string;
  innerXml: string;
  hasChildElements: boolean;
}

export type ParsedProppatchRequest =
  | { ok: true; instructions: ProppatchInstruction[] }
  | { ok: false; status: 400; reason: string };

export type ParsedLockInfoRequest =
  | { ok: true; scope: "exclusive" | "shared"; type: "write"; ownerXml: string | null }
  | { ok: false; status: 400; reason: string };

export type ReadXmlBodyResult =
  | { ok: true; text: string; byteLength: number }
  | { ok: false; status: 413 | 400; reason: string };

export interface SerializedDavProp {
  ns: string;
  name: string;
  /** Raw pre-escaped inner XML (e.g. `<D:collection/>` or complex dead property XML). Mutually exclusive with `text`. */
  rawXml?: string;
  /** Plain text content to be XML-escaped. If both `rawXml` and `text` are undefined/empty, renders self-closing tag. */
  text?: string;
}

export interface DavPropstatBlock {
  status: string; // e.g. "HTTP/1.1 200 OK" | "HTTP/1.1 404 Not Found" | "HTTP/1.1 403 Forbidden" | "HTTP/1.1 424 Failed Dependency"
  props: SerializedDavProp[];
  errorTag?: string; // e.g. "cannot-modify-protected-property"
  responseDescription?: string;
}

export interface DavResponseEntry {
  href: string;
  propstats: DavPropstatBlock[];
  status?: string;
}

export interface ActiveLockRenderInfo {
  token: string;
  scope: "exclusive" | "shared";
  depth: "0" | "infinity";
  ownerXml: string | null;
  timeoutSecondsRemaining: number;
  lockRootHref: string;
}

function unescapePredefinedXmlEntities(input: string): string {
  if (!input.includes("&")) return input;
  return input.replace(/&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (full, ent: string) => {
    switch (ent) {
      case "amp":
        return "&";
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default: {
        const code = ent.startsWith("#x") || ent.startsWith("#X")
          ? parseInt(ent.slice(2), 16)
          : parseInt(ent.slice(1), 10);
        if (!Number.isFinite(code) || code <= 0 || code > 0x10ffff) return full;
        if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return "";
        try {
          return String.fromCodePoint(code);
        } catch {
          return full;
        }
      }
    }
  });
}

export async function readXmlBodyWithLimit(
  req: Request,
  maxBytes = MAX_WEBDAV_XML_BYTES,
): Promise<ReadXmlBodyResult> {
  const clHeader = req.headers.get("content-length");
  if (clHeader !== null) {
    const parsedLen = Number(clHeader.trim());
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { ok: false, status: 413, reason: `XML body exceeds maximum allowed size (${maxBytes} bytes)` };
    }
  }

  if (!req.body) {
    return { ok: true, text: "", byteLength: 0 };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.length === 0) continue;
      total += value.length;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413, reason: `XML body exceeds maximum allowed size (${maxBytes} bytes)` };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, reason: "Failed to read request body" };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  if (total === 0) {
    return { ok: true, text: "", byteLength: 0 };
  }

  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.length;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return { ok: true, text, byteLength: total };
  } catch {
    return { ok: false, status: 400, reason: "Invalid UTF-8 in XML request body" };
  }
}

function serializeChildElementsForInnerXml(el: XmlElement): string {
  const attrs: string[] = [];
  if (el.ns) {
    attrs.push(`xmlns="${xmlEscape(el.ns)}"`);
  }
  for (const [k, v] of Object.entries(el.attrs)) {
    if (VALID_XML_NCNAME_RE.test(k)) {
      attrs.push(`${k}="${xmlEscape(v)}"`);
    }
  }
  const tagName = VALID_XML_NCNAME_RE.test(el.localName) ? el.localName : "item";
  const attrStr = attrs.length > 0 ? ` ${attrs.join(" ")}` : "";
  if (el.children.length === 0 && el.text.length === 0) {
    return `<${tagName}${attrStr}/>`;
  }
  return `<${tagName}${attrStr}>${el.innerXml}</${tagName}>`;
}

function buildElementTree(
  rawNode: Record<string, any>,
  inheritedNs: Map<string, string>,
): { ok: true; element: XmlElement } | { ok: false; reason: string } {
  const tagKey = Object.keys(rawNode).find(
    (k) => k !== ":@" && k !== "#text" && k !== "#comment" && !k.startsWith("?"),
  );
  if (!tagKey) {
    return { ok: false, reason: "Malformed XML element node" };
  }

  const nsMap = new Map(inheritedNs);
  const rawAttrs: Record<string, string> = (rawNode[":@"] as Record<string, string> | undefined) ?? {};
  const attrs: Record<string, string> = {};

  for (const [rawKey, rawVal] of Object.entries(rawAttrs)) {
    const attrName = rawKey.startsWith("@_") ? rawKey.slice(2) : rawKey;
    const val = unescapePredefinedXmlEntities(String(rawVal ?? ""));
    if (attrName === "xmlns") {
      nsMap.set("", val);
    } else if (attrName.startsWith("xmlns:")) {
      const prefix = attrName.slice(6);
      if (prefix) nsMap.set(prefix, val);
    } else {
      attrs[attrName] = val;
    }
  }

  const colonIdx = tagKey.indexOf(":");
  let ns: string;
  let localName: string;
  if (colonIdx > 0) {
    const prefix = tagKey.slice(0, colonIdx);
    localName = tagKey.slice(colonIdx + 1);
    const resolved = nsMap.get(prefix);
    if (resolved === undefined) {
      return { ok: false, reason: `Unbound XML namespace prefix '${prefix}'` };
    }
    ns = resolved;
  } else {
    localName = tagKey;
    ns = nsMap.get("") ?? "";
  }

  if (!VALID_XML_NCNAME_RE.test(localName)) {
    return { ok: false, reason: `Invalid XML element local name '${localName}'` };
  }

  const rawChildren = Array.isArray(rawNode[tagKey]) ? (rawNode[tagKey] as Array<Record<string, any>>) : [];
  const children: XmlElement[] = [];
  const textParts: string[] = [];
  const innerParts: string[] = [];

  for (const child of rawChildren) {
    if ("#comment" in child) continue;
    if ("#text" in child) {
      const t = unescapePredefinedXmlEntities(String(child["#text"] ?? ""));
      textParts.push(t);
      innerParts.push(xmlEscape(t));
      continue;
    }
    const built = buildElementTree(child, nsMap);
    if (!built.ok) return built;
    children.push(built.element);
    innerParts.push(serializeChildElementsForInnerXml(built.element));
  }

  return {
    ok: true,
    element: {
      ns,
      localName,
      rawName: tagKey,
      attrs,
      children,
      text: textParts.join(""),
      innerXml: innerParts.join(""),
    },
  };
}

export function parseHardenedWebDavXml(
  xml: string,
): { ok: true; root: XmlElement } | { ok: false; status: 400; reason: string } {
  const trimmed = xml.trim();
  if (!trimmed) {
    return { ok: false, status: 400, reason: "Empty XML document" };
  }
  if (DOCTYPE_OR_ENTITY_RE.test(trimmed)) {
    return { ok: false, status: 400, reason: "XML DOCTYPE and ENTITY declarations are forbidden" };
  }
  const valid = XMLValidator.validate(trimmed, { allowBooleanAttributes: true });
  if (valid !== true) {
    return { ok: false, status: 400, reason: `Malformed XML: ${valid.err?.msg ?? "syntax error"}` };
  }

  let parsed: Array<Record<string, any>>;
  try {
    parsed = orderedXmlParser.parse(trimmed) as Array<Record<string, any>>;
  } catch {
    return { ok: false, status: 400, reason: "Malformed XML document" };
  }

  if (!Array.isArray(parsed)) {
    return { ok: false, status: 400, reason: "Malformed XML root" };
  }

  const rootNode = parsed.find((node) => {
    const keys = Object.keys(node).filter((k) => k !== ":@" && k !== "#text" && k !== "#comment" && !k.startsWith("?"));
    return keys.length > 0;
  });
  if (!rootNode) {
    return { ok: false, status: 400, reason: "Missing XML root element" };
  }

  const built = buildElementTree(rootNode, new Map([["xml", "http://www.w3.org/XML/1998/namespace"]]));
  if (!built.ok) {
    return { ok: false, status: 400, reason: built.reason };
  }
  return { ok: true, root: built.element };
}

export function parsePropfindXml(xml: string): ParsedPropfindRequest {
  if (!xml.trim()) {
    return { ok: true, mode: "allprop", props: [], include: [] };
  }
  const parsed = parseHardenedWebDavXml(xml);
  if (!parsed.ok) return parsed;

  const root = parsed.root;
  if (root.ns !== DAV_NS || root.localName !== "propfind") {
    return { ok: false, status: 400, reason: "PROPFIND root element must be {DAV:}propfind" };
  }

  const allpropEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "allprop");
  const propnameEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "propname");
  const propEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "prop");
  const includeEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "include");

  if (allpropEl) {
    const include: PropNameRef[] = includeEl
      ? includeEl.children.map((c) => ({ ns: c.ns, name: c.localName }))
      : [];
    return { ok: true, mode: "allprop", props: [], include };
  }
  if (propnameEl) {
    return { ok: true, mode: "propname", props: [], include: [] };
  }
  if (propEl) {
    const props: PropNameRef[] = propEl.children.map((c) => ({ ns: c.ns, name: c.localName }));
    return { ok: true, mode: "prop", props, include: [] };
  }

  return { ok: false, status: 400, reason: "PROPFIND must contain <allprop/>, <propname/>, or <prop>" };
}

export function parseProppatchXml(xml: string): ParsedProppatchRequest {
  const parsed = parseHardenedWebDavXml(xml);
  if (!parsed.ok) return parsed;

  const root = parsed.root;
  if (root.ns !== DAV_NS || root.localName !== "propertyupdate") {
    return { ok: false, status: 400, reason: "PROPPATCH root element must be {DAV:}propertyupdate" };
  }

  const instructions: ProppatchInstruction[] = [];
  for (const child of root.children) {
    if (child.ns !== DAV_NS || (child.localName !== "set" && child.localName !== "remove")) {
      continue;
    }
    const op = child.localName as "set" | "remove";
    const propContainer = child.children.find((c) => c.ns === DAV_NS && c.localName === "prop");
    if (!propContainer) {
      return { ok: false, status: 400, reason: `<D:${op}> must contain a <D:prop> child` };
    }
    for (const p of propContainer.children) {
      instructions.push({
        op,
        ns: p.ns,
        name: p.localName,
        text: p.text,
        innerXml: p.innerXml,
        hasChildElements: p.children.length > 0,
      });
    }
  }

  return { ok: true, instructions };
}

export function sanitizeOwnerXml(ownerEl: XmlElement): string {
  const serialized = ownerEl.innerXml.trim();
  const encoder = new TextEncoder();
  const bytes = encoder.encode(serialized);
  if (bytes.length <= MAX_LOCK_OWNER_XML_BYTES) {
    return serialized;
  }
  // Safe fallback: truncate plain text representation cleanly within 2 KiB so XML stays valid
  const safeText = xmlEscape(ownerEl.text.trim().slice(0, 512));
  return safeText;
}

export function parseLockInfoXml(xml: string): ParsedLockInfoRequest {
  const parsed = parseHardenedWebDavXml(xml);
  if (!parsed.ok) return parsed;

  const root = parsed.root;
  if (root.ns !== DAV_NS || root.localName !== "lockinfo") {
    return { ok: false, status: 400, reason: "LOCK body root element must be {DAV:}lockinfo" };
  }

  const scopeEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "lockscope");
  const typeEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "locktype");
  if (!scopeEl || !typeEl) {
    return { ok: false, status: 400, reason: "LOCK <lockinfo> requires <lockscope> and <locktype>" };
  }

  const isExclusive = scopeEl.children.some((c) => c.ns === DAV_NS && c.localName === "exclusive");
  const isShared = scopeEl.children.some((c) => c.ns === DAV_NS && c.localName === "shared");
  if (!isExclusive && !isShared) {
    return { ok: false, status: 400, reason: "LOCK <lockscope> must be <exclusive/> or <shared/>" };
  }

  const isWrite = typeEl.children.some((c) => c.ns === DAV_NS && c.localName === "write");
  if (!isWrite) {
    return { ok: false, status: 400, reason: "Only <D:write/> locktype is supported" };
  }

  const ownerEl = root.children.find((c) => c.ns === DAV_NS && c.localName === "owner");
  const ownerXml = ownerEl ? sanitizeOwnerXml(ownerEl) : null;

  return {
    ok: true,
    scope: isExclusive ? "exclusive" : "shared",
    type: "write",
    ownerXml,
  };
}

/**
 * Per-segment RFC 3986 encoding for WebDAV `<D:href>`.
 * Collections ALWAYS end with `/`; files NEVER end with `/`.
 */
export function encodeDavHref(mountPrefix: string, segments: string[], isCollection: boolean): string {
  const cleanMount = mountPrefix.replace(/\/+$/, "");
  const encoded = segments
    .filter((s) => s.length > 0)
    .map((seg) =>
      encodeURIComponent(seg).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`),
    );
  const base = encoded.length > 0 ? `${cleanMount}/${encoded.join("/")}` : cleanMount || "/";
  if (isCollection) {
    return base.endsWith("/") ? base : `${base}/`;
  }
  return base.replace(/\/+$/, "") || "/";
}

function renderPropElement(prop: SerializedDavProp): string {
  const safeName = VALID_XML_NCNAME_RE.test(prop.name) ? prop.name : "invalid";
  let openTag: string;
  let closeTag: string;

  if (prop.ns === DAV_NS) {
    openTag = `D:${safeName}`;
    closeTag = `D:${safeName}`;
  } else if (prop.ns === MS_NS) {
    openTag = `Z:${safeName}`;
    closeTag = `Z:${safeName}`;
  } else if (prop.ns === "") {
    openTag = `${safeName} xmlns=""`;
    closeTag = safeName;
  } else {
    openTag = `${safeName} xmlns="${xmlEscape(prop.ns)}"`;
    closeTag = safeName;
  }

  if (prop.rawXml !== undefined) {
    if (prop.rawXml.length === 0) return `<${openTag}/>`;
    return `<${openTag}>${prop.rawXml}</${closeTag}>`;
  }
  if (prop.text !== undefined) {
    if (prop.text.length === 0) return `<${openTag}/>`;
    return `<${openTag}>${xmlEscape(prop.text)}</${closeTag}>`;
  }
  return `<${openTag}/>`;
}

export function buildSupportedLockXml(readOnly: boolean): string {
  if (readOnly) return "";
  return (
    `<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>` +
    `<D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>`
  );
}

export function buildActiveLockXml(lock: ActiveLockRenderInfo): string {
  const scopeTag = lock.scope === "shared" ? "<D:shared/>" : "<D:exclusive/>";
  const depthStr = lock.depth === "infinity" ? "infinity" : "0";
  const timeoutSec = Math.max(1, Math.floor(lock.timeoutSecondsRemaining));
  const ownerPart = lock.ownerXml ? `<D:owner>${lock.ownerXml}</D:owner>` : "";
  return (
    `<D:activelock>` +
    `<D:locktype><D:write/></D:locktype>` +
    `<D:lockscope>${scopeTag}</D:lockscope>` +
    `<D:depth>${depthStr}</D:depth>` +
    ownerPart +
    `<D:timeout>Second-${timeoutSec}</D:timeout>` +
    `<D:locktoken><D:href>${xmlEscape(lock.token)}</D:href></D:locktoken>` +
    `<D:lockroot><D:href>${xmlEscape(lock.lockRootHref)}</D:href></D:lockroot>` +
    `</D:activelock>`
  );
}

export function buildLockDiscoveryResponseXml(lock: ActiveLockRenderInfo): string {
  return (
    `<?xml version="1.0" encoding="utf-8"?>` +
    `<D:prop xmlns:D="DAV:"><D:lockdiscovery>${buildActiveLockXml(lock)}</D:lockdiscovery></D:prop>`
  );
}

export function buildMultistatusXml(responses: DavResponseEntry[]): string {
  const parts: string[] = [
    `<?xml version="1.0" encoding="utf-8"?>`,
    `<D:multistatus xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">`,
  ];

  for (const r of responses) {
    parts.push(`<D:response>`);
    parts.push(`<D:href>${xmlEscape(r.href)}</D:href>`);
    if (r.status) {
      parts.push(`<D:status>${xmlEscape(r.status)}</D:status>`);
    }
    for (const ps of r.propstats) {
      if (ps.props.length === 0) continue;
      parts.push(`<D:propstat>`);
      parts.push(`<D:prop>`);
      for (const p of ps.props) {
        parts.push(renderPropElement(p));
      }
      parts.push(`</D:prop>`);
      parts.push(`<D:status>${xmlEscape(ps.status)}</D:status>`);
      if (ps.errorTag) {
        parts.push(`<D:error><D:${ps.errorTag}/></D:error>`);
      }
      if (ps.responseDescription) {
        parts.push(`<D:responsedescription>${xmlEscape(ps.responseDescription)}</D:responsedescription>`);
      }
      parts.push(`</D:propstat>`);
    }
    parts.push(`</D:response>`);
  }

  parts.push(`</D:multistatus>`);
  return parts.join("");
}

export function buildDavErrorXml(conditionTag: string, href?: string): string {
  const inner = href
    ? `<D:${conditionTag}><D:href>${xmlEscape(href)}</D:href></D:${conditionTag}>`
    : `<D:${conditionTag}/>`;
  return `<?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:">${inner}</D:error>`;
}

export { formatHttpDate, formatIsoDate, xmlEscape };
