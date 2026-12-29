// Bucket CORS rule validation + AWS S3-compatible origin/method/header matching (shared by gateway, API and console)
import { describe, expect, it } from "bun:test";
import {
  CORS_RULE_PRESETS,
  CorsConfigError,
  corsHeaderMatches,
  corsOriginError,
  corsOriginMatches,
  corsRequestOriginError,
  findMatchingCorsRule,
  normalizeCorsOrigin,
  normalizeCorsRules,
  parseRequestedHeaders,
  parseStoredCorsRules,
} from "../packages/contracts/src/cors.ts";

describe("normalizeCorsOrigin", () => {
  it("accepts *, exact origins, ports, IPv6 and custom app schemes", () => {
    expect(normalizeCorsOrigin("*")).toBe("*");
    expect(normalizeCorsOrigin(" https://Photos.Example.com ")).toBe("https://photos.example.com");
    expect(normalizeCorsOrigin("http://localhost:3000")).toBe("http://localhost:3000");
    expect(normalizeCorsOrigin("http://[::1]:8080")).toBe("http://[::1]:8080");
    expect(normalizeCorsOrigin("ente://app")).toBe("ente://app");
  });

  it("accepts a leading subdomain wildcard and a port wildcard", () => {
    expect(normalizeCorsOrigin("https://*.Example.com")).toBe("https://*.example.com");
    expect(normalizeCorsOrigin("http://localhost:*")).toBe("http://localhost:*");
    expect(normalizeCorsOrigin("https://*.example.com:*")).toBe("https://*.example.com:*");
  });

  it("rejects paths, trailing slashes, null, and unsafe or broad wildcards", () => {
    for (const bad of [
      "https://example.com/",
      "https://example.com/path",
      "https://example.com?x=1",
      "https://user@example.com",
      "example.com",
      "null",
      "https://*",
      "https://*.com",
      "https://*example.com",
      "https://app.*.example.com",
      "https://ex*ample.com",
      "*.example.com",
      "https://example.com:99999",
      "https://example.com:0",
      "http://localhost:080",
      "https://exa mple.com",
      "",
    ]) {
      expect(() => normalizeCorsOrigin(bad)).toThrow(CorsConfigError);
    }
    expect(corsOriginError("https://example.com/")).toContain("trailing");
    expect(corsOriginError("https://*.com")).toContain("too broad");
    expect(corsOriginError("https://ok.example.com")).toBeNull();

    // Concrete browser request origin validator rejects wildcards and "*"
    expect(corsRequestOriginError("https://photos.example.com")).toBeNull();
    expect(corsRequestOriginError("http://localhost:5173")).toBeNull();
    expect(corsRequestOriginError("*")).toContain("concrete browser origin");
    expect(corsRequestOriginError("https://*.example.com")).toContain("wildcards belong in the rule");
    expect(corsRequestOriginError("http://localhost:*")).toContain("wildcards belong in the rule");
    expect(corsRequestOriginError("null")).toContain("null");
  });
});

describe("corsOriginMatches", () => {
  it("matches * and exact origins only", () => {
    expect(corsOriginMatches("*", "https://anything.test")).toBe(true);
    expect(corsOriginMatches("https://app.example.com", "https://app.example.com")).toBe(true);
    expect(corsOriginMatches("https://app.example.com", "http://app.example.com")).toBe(false);
    expect(corsOriginMatches("https://app.example.com", "https://app.example.com:8443")).toBe(false);
    expect(corsOriginMatches("https://app.example.com", "https://app.example.com.evil.test")).toBe(false);
  });

  it("matches subdomain wildcards safely", () => {
    const p = "https://*.example.com";
    expect(corsOriginMatches(p, "https://a.example.com")).toBe(true);
    expect(corsOriginMatches(p, "https://a.b.example.com")).toBe(true);
    expect(corsOriginMatches(p, "https://example.com")).toBe(false);
    expect(corsOriginMatches(p, "https://evilexample.com")).toBe(false);
    expect(corsOriginMatches(p, "https://example.com.evil.test")).toBe(false);
    expect(corsOriginMatches(p, "https://a.example.com.evil.test")).toBe(false);
    expect(corsOriginMatches(p, "http://a.example.com")).toBe(false);
    expect(corsOriginMatches(p, "https://a.example.com:8443")).toBe(false);
    expect(corsOriginMatches(p, "https://evil.test/.example.com")).toBe(false);
    expect(corsOriginMatches(p, "null")).toBe(false);
  });

  it("matches port wildcards on the same host only", () => {
    expect(corsOriginMatches("http://localhost:*", "http://localhost:5173")).toBe(true);
    expect(corsOriginMatches("http://localhost:*", "http://localhost")).toBe(true);
    expect(corsOriginMatches("http://localhost:*", "http://localhost.evil.test:5173")).toBe(false);
    expect(corsOriginMatches("http://localhost:*", "https://localhost:5173")).toBe(false);
  });

  it("never matches legacy patterns it cannot parse", () => {
    expect(corsOriginMatches("https://ex*ample.com", "https://exevilample.com")).toBe(false);
    expect(corsOriginMatches("https://example.com/", "https://example.com")).toBe(false);
  });
});

describe("headers", () => {
  it("matches header names case-insensitively with one wildcard", () => {
    expect(corsHeaderMatches("*", "Authorization")).toBe(true);
    expect(corsHeaderMatches("*", "bad header\t")).toBe(false);
    expect(corsHeaderMatches("x-amz-*", "X-Amz-Date")).toBe(true);
    expect(corsHeaderMatches("x-amz-*", "content-type")).toBe(false);
    expect(corsHeaderMatches("Content-Type", "content-type")).toBe(true);
    expect(parseRequestedHeaders("content-type, x-amz-date ,,")).toEqual(["content-type", "x-amz-date"]);
  });
});

describe("normalizeCorsRules", () => {
  it("normalizes rules from an array or a CORSRules object", () => {
    const rules = normalizeCorsRules({
      CORSRules: [
        {
          ID: " ente ",
          AllowedOrigins: ["https://Photos.Example.com", "https://photos.example.com"],
          AllowedMethods: ["get", "PUT", "GET"],
          AllowedHeaders: ["*"],
          ExposeHeaders: ["ETag"],
          MaxAgeSeconds: "3600",
        },
      ],
    });
    expect(rules).toEqual([
      {
        ID: "ente",
        AllowedOrigins: ["https://photos.example.com"],
        AllowedMethods: ["GET", "PUT"],
        AllowedHeaders: ["*"],
        ExposeHeaders: ["ETag"],
        MaxAgeSeconds: 3600,
      },
    ]);
    expect(normalizeCorsRules([{ AllowedOrigins: "*", AllowedMethods: "GET" }])).toEqual([
      { AllowedOrigins: ["*"], AllowedMethods: ["GET"] },
    ]);
  });

  it("rejects bad configurations with a path to the field", () => {
    const cases: Array<[unknown, string]> = [
      [{}, "CORSRules"],
      [[], "at least one rule"],
      [[{ AllowedMethods: ["GET"] }], "CORSRules[0].AllowedOrigins"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: [] }], "CORSRules[0].AllowedMethods"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["PATCH"] }], "PATCH"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["GET"], MaxAgeSeconds: -1 }], "MaxAgeSeconds"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["GET"], ExposeHeaders: ["*"] }], "ExposeHeaders"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["GET"], AllowedHeaders: ["a*b*"] }], "at most one"],
      [[{ AllowedOrigins: ["*"], AllowedMethods: ["GET"], Extra: 1 }], "unsupported field"],
      [[{ AllowedOrigins: ["https://*.com"], AllowedMethods: ["GET"] }], "CORSRules[0].AllowedOrigins[0]"],
      [
        [
          { ID: "a", AllowedOrigins: ["*"], AllowedMethods: ["GET"] },
          { ID: "a", AllowedOrigins: ["*"], AllowedMethods: ["PUT"] },
        ],
        "more than once",
      ],
      [Array.from({ length: 101 }, () => ({ AllowedOrigins: ["*"], AllowedMethods: ["GET"] })), "at most 100"],
    ];
    for (const [input, msg] of cases) {
      expect(() => normalizeCorsRules(input)).toThrow(msg);
    }
  });

  it("keeps every preset valid", () => {
    for (const preset of CORS_RULE_PRESETS) {
      expect(normalizeCorsRules([preset.rule])).toHaveLength(1);
    }
  });
});

describe("findMatchingCorsRule", () => {
  const rules = normalizeCorsRules([
    { ID: "read", AllowedOrigins: ["*"], AllowedMethods: ["GET", "HEAD"] },
    {
      ID: "upload",
      AllowedOrigins: ["https://*.example.com"],
      AllowedMethods: ["PUT", "POST"],
      AllowedHeaders: ["content-type", "x-amz-*"],
    },
  ]);

  it("checks origin, method and every requested header, first rule wins", () => {
    expect(findMatchingCorsRule(rules, { origin: "https://x.test", method: "GET" })?.ID).toBe("read");
    expect(findMatchingCorsRule(rules, { origin: "https://x.test", method: "GET", requestHeaders: ["range"] })).toBeNull();
    expect(
      findMatchingCorsRule(rules, {
        origin: "https://photos.example.com",
        method: "put",
        requestHeaders: ["Content-Type", "X-Amz-Date"],
      })?.ID,
    ).toBe("upload");
    expect(
      findMatchingCorsRule(rules, { origin: "https://photos.example.com", method: "PUT", requestHeaders: ["authorization"] }),
    ).toBeNull();
    expect(findMatchingCorsRule(rules, { origin: "https://x.test", method: "PUT" })).toBeNull();
    expect(findMatchingCorsRule(rules, { origin: "https://photos.example.com", method: "DELETE" })).toBeNull();
  });
});

describe("parseStoredCorsRules", () => {
  it("reads stored rows and tolerates legacy or broken JSON", () => {
    expect(parseStoredCorsRules(null)).toBeNull();
    expect(parseStoredCorsRules("not json")).toBeNull();
    expect(
      parseStoredCorsRules(
        JSON.stringify([
          {
            AllowedOrigins: ["*"],
            AllowedMethods: ["get"],
            AllowedHeaders: ["content-type", 123, null],
            ExposeHeaders: ["ETag", { bad: true }],
            MaxAgeSeconds: undefined,
          },
        ]),
      ),
    ).toEqual([
      {
        AllowedOrigins: ["*"],
        AllowedMethods: ["GET"],
        AllowedHeaders: ["content-type"],
        ExposeHeaders: ["ETag"],
      },
    ]);
  });
});
