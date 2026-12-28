// RFC 4918 §10.4 WebDAV `If` Header Parser & Evaluator
// Supports BOTH No-tag-list and Tagged-list productions, `Not` negation, lock state tokens (<urn:uuid:...>),
// and entity-tags (["etag"] / [W/"etag"]).

export interface IfCondition {
  negated: boolean;
  kind: "token" | "etag";
  value: string;
}

export interface IfList {
  conditions: IfCondition[];
}

export interface IfResourceClause {
  /** Normalized pathname for tagged-list, or `null` for no-tag-list (applies to Request-URI) */
  resourceTag: string | null;
  lists: IfList[];
}

export interface ParsedIfHeader {
  isTagged: boolean;
  clauses: IfResourceClause[];
}

export interface ResourceIfState {
  activeLockTokens: Set<string>;
  etag: string | null;
}

export interface IfEvaluationResult {
  matched: boolean;
  /** Lock tokens explicitly submitted per normalized resource path */
  submittedTokensByPath: Map<string, Set<string>>;
  /** Union of all lock tokens submitted across the entire If header */
  allSubmittedTokens: Set<string>;
}

/**
 * Normalizes a DAV URL or path tag into a canonical pathname for comparison
 * (strips scheme/host/query/fragment, decodes percent-encoding per segment, strips trailing `/` except root `/`).
 */
export function normalizeIfResourcePath(rawUriOrPath: string): string {
  let pathname = rawUriOrPath.trim();
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(pathname)) {
    try {
      pathname = new URL(pathname).pathname;
    } catch {
      // keep raw
    }
  }
  const qIdx = pathname.indexOf("?");
  if (qIdx >= 0) pathname = pathname.slice(0, qIdx);
  const hIdx = pathname.indexOf("#");
  if (hIdx >= 0) pathname = pathname.slice(0, hIdx);

  const decoded = pathname
    .split("/")
    .map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch {
        return seg;
      }
    })
    .join("/");

  const collapsed = decoded.replace(/\/+/g, "/");
  if (collapsed.length > 1 && collapsed.endsWith("/")) {
    return collapsed.slice(0, -1);
  }
  return collapsed || "/";
}

function skipWs(src: string, pos: number): number {
  while (pos < src.length && (src[pos] === " " || src[pos] === "\t" || src[pos] === "\r" || src[pos] === "\n")) {
    pos++;
  }
  return pos;
}

function parseCodedUrl(src: string, pos: number): { value: string; nextPos: number } | null {
  if (src[pos] !== "<") return null;
  const closeIdx = src.indexOf(">", pos + 1);
  if (closeIdx <= pos + 1) return null;
  const inner = src.slice(pos + 1, closeIdx).trim();
  if (!inner || /[\s<>]/.test(inner)) return null;
  return { value: inner, nextPos: closeIdx + 1 };
}

function parseEntityTag(src: string, pos: number): { value: string; nextPos: number } | null {
  if (src[pos] !== "[") return null;
  const closeIdx = src.indexOf("]", pos + 1);
  if (closeIdx <= pos + 1) return null;
  const inner = src.slice(pos + 1, closeIdx).trim();
  if (!inner) return null;
  return { value: inner, nextPos: closeIdx + 1 };
}

function parseConditionList(src: string, pos: number): { list: IfList; nextPos: number } | null {
  if (src[pos] !== "(") return null;
  pos++;
  const conditions: IfCondition[] = [];

  while (pos < src.length) {
    pos = skipWs(src, pos);
    if (pos >= src.length) return null;
    if (src[pos] === ")") {
      if (conditions.length === 0) return null; // RFC 4918 requires 1*Condition
      return { list: { conditions }, nextPos: pos + 1 };
    }

    let negated = false;
    if (src.slice(pos, pos + 3).toLowerCase() === "not") {
      const afterNot = src[pos + 3];
      if (afterNot === " " || afterNot === "\t" || afterNot === "<" || afterNot === "[") {
        negated = true;
        pos = skipWs(src, pos + 3);
      }
    }

    if (src[pos] === "<") {
      const tok = parseCodedUrl(src, pos);
      if (!tok) return null;
      conditions.push({ negated, kind: "token", value: tok.value });
      pos = tok.nextPos;
    } else if (src[pos] === "[") {
      const etag = parseEntityTag(src, pos);
      if (!etag) return null;
      conditions.push({ negated, kind: "etag", value: etag.value });
      pos = etag.nextPos;
    } else {
      return null;
    }
  }

  return null;
}

/**
 * Parses an RFC 4918 §10.4 `If` header string. Returns `null` if syntactically malformed.
 */
export function parseIfHeader(headerValue: string): ParsedIfHeader | null {
  const src = headerValue.trim();
  if (!src) return null;

  let pos = skipWs(src, 0);
  if (pos >= src.length) return null;

  // Determine tagged-list vs no-tag-list
  if (src[pos] === "(") {
    const lists: IfList[] = [];
    while (pos < src.length) {
      pos = skipWs(src, pos);
      if (pos >= src.length) break;
      const parsedList = parseConditionList(src, pos);
      if (!parsedList) return null;
      lists.push(parsedList.list);
      pos = parsedList.nextPos;
    }
    if (lists.length === 0) return null;
    return {
      isTagged: false,
      clauses: [{ resourceTag: null, lists }],
    };
  }

  if (src[pos] === "<") {
    const clauses: IfResourceClause[] = [];
    while (pos < src.length) {
      pos = skipWs(src, pos);
      if (pos >= src.length) break;
      const tag = parseCodedUrl(src, pos);
      if (!tag) return null;
      pos = skipWs(src, tag.nextPos);
      const lists: IfList[] = [];
      while (pos < src.length && src[pos] === "(") {
        const parsedList = parseConditionList(src, pos);
        if (!parsedList) return null;
        lists.push(parsedList.list);
        pos = skipWs(src, parsedList.nextPos);
      }
      if (lists.length === 0) return null;
      clauses.push({
        resourceTag: normalizeIfResourcePath(tag.value),
        lists,
      });
    }
    if (clauses.length === 0) return null;
    return {
      isTagged: true,
      clauses,
    };
  }

  return null;
}

function etagStrongMatches(conditionEtag: string, resourceEtag: string | null): boolean {
  if (!resourceEtag) return false;
  const trimmedCond = conditionEtag.trim();
  // RFC 4918 §10.4.3: weak ETags never match under strong comparison
  if (trimmedCond.startsWith("W/") || trimmedCond.startsWith("w/")) return false;
  const cleanCond = trimmedCond.replace(/^"|"$/g, "");
  const cleanRes = resourceEtag.trim().replace(/^W\//i, "").replace(/^"|"$/g, "");
  return cleanCond.length > 0 && cleanCond === cleanRes;
}

/**
 * Evaluates a parsed RFC 4918 `If` header against resource lock & ETag states.
 * - Conditions within a single `(...)` list are ANDed.
 * - Multiple `(...)` lists for the SAME resource are ORed.
 * - Distinct tagged resources are ANDed.
 * - All non-negated lock tokens presented for each resource are collected as submitted lock tokens.
 */
export async function evaluateIfHeader(params: {
  parsed: ParsedIfHeader;
  requestResourcePath: string;
  getResourceState: (normalizedPath: string) => Promise<ResourceIfState>;
}): Promise<IfEvaluationResult> {
  const reqNorm = normalizeIfResourcePath(params.requestResourcePath);
  const grouped = new Map<string, IfList[]>();
  const submittedTokensByPath = new Map<string, Set<string>>();
  const allSubmittedTokens = new Set<string>();

  for (const clause of params.parsed.clauses) {
    const targetPath = clause.resourceTag ?? reqNorm;
    const existing = grouped.get(targetPath) ?? [];
    existing.push(...clause.lists);
    grouped.set(targetPath, existing);

    let tokSet = submittedTokensByPath.get(targetPath);
    if (!tokSet) {
      tokSet = new Set<string>();
      submittedTokensByPath.set(targetPath, tokSet);
    }
    for (const list of clause.lists) {
      for (const cond of list.conditions) {
        if (cond.kind === "token" && !cond.negated) {
          tokSet.add(cond.value);
          allSubmittedTokens.add(cond.value);
        }
      }
    }
  }

  // Evaluate each distinct resource group
  let allGroupsMatched = true;
  for (const [targetPath, lists] of grouped.entries()) {
    const state = await params.getResourceState(targetPath);
    let groupMatched = false;

    for (const list of lists) {
      let listMatched = true;
      for (const cond of list.conditions) {
        let condTrue: boolean;
        if (cond.kind === "token") {
          condTrue = state.activeLockTokens.has(cond.value);
        } else {
          condTrue = etagStrongMatches(cond.value, state.etag);
        }
        if (cond.negated) condTrue = !condTrue;
        if (!condTrue) {
          listMatched = false;
          break;
        }
      }
      if (listMatched) {
        groupMatched = true;
        break;
      }
    }

    if (!groupMatched) {
      allGroupsMatched = false;
      break;
    }
  }

  return {
    matched: allGroupsMatched,
    submittedTokensByPath,
    allSubmittedTokens,
  };
}
