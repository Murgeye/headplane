import { describe, expect, test } from "vitest";

import {
  asUserReference,
  formatPolicy,
  groupsForUser,
  hasPortSpec,
  isValidGroupName,
  isValidHostName,
  isValidRoute,
  isValidTagName,
  parsePolicy,
  patchPolicy,
  type Policy,
  policyDestinations,
  policySources,
  serializePolicy,
  setUserGroups,
  withDefaultPort,
} from "~/utils/acl-policy";

const POLICY = `{
  // Teams that can be referenced from rules
  "groups": {
    "group:eng": ["alice@", "bob@"],
    "group:ops": ["ops@"]
  },
  "tagOwners": {
    "tag:server": ["group:ops"]
  },
  "hosts": {
    "office": "100.64.0.0/24"
  },
  "acls": [
    { "action": "accept", "src": ["group:eng"], "dst": ["tag:server:22"] }
  ],
  "ssh": [
    { "action": "check", "src": ["group:ops"], "dst": ["tag:server"], "users": ["root"], "checkPeriod": "12h" }
  ],
  "grants": [
    { "src": ["group:eng"], "dst": ["tag:server"], "ip": ["tcp:443"] }
  ],
  "autoApprovers": {
    "routes": { "10.0.0.0/8": ["group:ops"] },
    "exitNode": ["tag:exit"]
  },
  "nodeAttrs": [{ "target": ["*"], "attr": ["funnel"] }]
}`;

function parseOrThrow(raw: string) {
  const result = parsePolicy(raw);
  if (!result.ok) {
    throw new Error(result.error);
  }
  return result;
}

describe("parsePolicy", () => {
  test("parses an empty policy into an empty model", () => {
    const result = parseOrThrow("");
    expect(result.policy).toEqual({
      groups: {},
      tagOwners: {},
      hosts: {},
      acls: [],
      ssh: [],
      grants: [],
      autoApprovers: { routes: {}, exitNode: [], extra: {} },
      extra: {},
      keyOrder: [],
    });
    expect(result.hasComments).toBe(false);
  });

  test("does not report comments for a policy that only has trailing commas", () => {
    const result = parseOrThrow(`{
      "groups": { "group:eng": ["alice@"], },
    }`);

    expect(result.hasComments).toBe(false);
  });

  test("parses HuJSON with comments and trailing commas", () => {
    const result = parseOrThrow(`{
      "groups": { "group:eng": ["alice@"], }, // a comment
    }`);

    expect(result.policy.groups).toEqual({ "group:eng": ["alice@"] });
    expect(result.hasComments).toBe(true);
  });

  test("parses every known section", () => {
    const { policy } = parseOrThrow(POLICY);

    expect(policy.groups).toEqual({
      "group:eng": ["alice@", "bob@"],
      "group:ops": ["ops@"],
    });
    expect(policy.tagOwners).toEqual({ "tag:server": ["group:ops"] });
    expect(policy.hosts).toEqual({ office: "100.64.0.0/24" });
    expect(policy.acls).toEqual([
      { action: "accept", src: ["group:eng"], dst: ["tag:server:22"], extra: {} },
    ]);
    expect(policy.ssh).toEqual([
      {
        action: "check",
        src: ["group:ops"],
        dst: ["tag:server"],
        users: ["root"],
        checkPeriod: "12h",
        extra: {},
      },
    ]);
    expect(policy.grants).toEqual([
      { src: ["group:eng"], dst: ["tag:server"], ip: ["tcp:443"], via: [], extra: {} },
    ]);
    expect(policy.autoApprovers).toEqual({
      routes: { "10.0.0.0/8": ["group:ops"] },
      exitNode: ["tag:exit"],
      extra: {},
    });
  });

  test("reads and writes grant via tags", () => {
    const { policy } = parseOrThrow(`{
      "grants": [{ "src": ["group:eng"], "dst": ["10.0.0.0/8"], "ip": ["*"], "via": ["tag:router"] }]
    }`);

    expect(policy.grants[0].via).toEqual(["tag:router"]);
    expect(policy.grants[0].extra).toEqual({});
    expect(serializePolicy(policy)).toContain(`"via": ["tag:router"]`);
    expect(
      serializePolicy({ ...policy, grants: [{ ...policy.grants[0], via: [] }] }),
    ).not.toContain(`"via"`);
  });

  test("keeps grant app capabilities as they were written", () => {
    const { policy } = parseOrThrow(`{
      "grants": [
        { "src": ["*"], "dst": ["tag:web"], "app": { "example.com/cap/web": [{ "admin": true }] } }
      ]
    }`);

    expect(policy.grants[0].ip).toEqual([]);
    expect(policy.grants[0].extra).toEqual({
      app: { "example.com/cap/web": [{ admin: true }] },
    });
    expect(serializePolicy(policy)).toContain(`"example.com/cap/web"`);
    expect(serializePolicy(policy)).not.toContain(`"ip"`);
  });

  test("keeps rule actions and unknown rule keys as they were written", () => {
    const { policy } = parseOrThrow(`{
      "acls": [
        { "action": "deny", "src": ["group:eng"], "dst": ["tag:server:22"], "srcPosture": ["posture:latest"] }
      ],
      "ssh": [
        { "action": "reject", "src": ["group:ops"], "dst": ["tag:server"], "users": ["root"], "acceptEnv": ["TERM"] }
      ]
    }`);

    expect(policy.acls[0].action).toBe("deny");
    expect(policy.acls[0].extra).toEqual({ srcPosture: ["posture:latest"] });
    expect(policy.ssh[0].action).toBe("reject");
    expect(policy.ssh[0].extra).toEqual({ acceptEnv: ["TERM"] });

    // An action the editor does not know must survive a round trip: rewriting
    // it as "accept" would widen the policy behind the operator's back.
    const serialized = serializePolicy(policy);
    expect(serialized).toContain('"action": "deny"');
    expect(serialized).toContain('"srcPosture": ["posture:latest"]');
    expect(serialized).toContain('"acceptEnv": ["TERM"]');
  });

  test("keeps unknown top-level keys in extra", () => {
    const { policy } = parseOrThrow(POLICY);
    expect(policy.extra).toEqual({
      nodeAttrs: [{ target: ["*"], attr: ["funnel"] }],
    });
  });

  test("reports where invalid JSON goes wrong", () => {
    const result = parsePolicy(`{\n  "acls": [ }`);
    if (result.ok) throw new Error("expected a parse error");

    expect(result.error).toBe("Value expected at line 2, column 13");
    expect(result.diagnostics[0]).toEqual({ from: 14, to: 15, message: "Value expected" });
  });

  test("rejects a policy that is not an object", () => {
    const result = parsePolicy("[]");
    expect(result).toEqual({
      ok: false,
      error: "The policy must be a JSON object",
      diagnostics: [{ from: 0, to: 2, message: "The policy must be a JSON object" }],
    });
  });

  test("tolerates sections with the wrong shape", () => {
    const { policy } = parseOrThrow(`{ "groups": "nope", "acls": { "a": 1 }, "hosts": [] }`);
    expect(policy.groups).toEqual({});
    expect(policy.acls).toEqual([]);
    expect(policy.hosts).toEqual({});
  });

  test("does not treat trailing-comma-like text inside strings as syntax", () => {
    const { policy } = parseOrThrow(`{ "custom": "keep ,} and ,] intact" }`);
    expect(policy.extra.custom).toBe("keep ,} and ,] intact");
  });
});

describe("formatPolicy", () => {
  test("formats HuJSON and keeps comments and trailing commas", () => {
    const result = formatPolicy(
      `{\n"groups":{\n"group:eng":["alice@",],\n},// team\n"acls":[\n]\n}`,
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.value).toContain("// team");
    expect(result.value).toContain('  "groups": {');
    expect(result.value).toContain('    "group:eng": ["alice@",],');
    expect(result.value.endsWith("\n")).toBe(true);
    expect(parsePolicy(result.value).ok).toBe(true);

    const formattedAgain = formatPolicy(result.value);
    expect(formattedAgain).toEqual(result);
  });

  test("keeps blank lines and inline arrays", () => {
    const result = formatPolicy(
      `{\n"groups": { "group:eng": ["alice@", "bob@"] },\n\n"acls": [\n// engineers\n{ "action": "accept", "src": ["group:eng"], "dst": ["*:*"] },\n\n{ "action": "accept", "src": ["*"], "dst": ["*:22"] },\n],\n}\n`,
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.value).toBe(
      `{\n  "groups": { "group:eng": ["alice@", "bob@"] },\n\n  "acls": [\n    // engineers\n    { "action": "accept", "src": ["group:eng"], "dst": ["*:*"] },\n\n    { "action": "accept", "src": ["*"], "dst": ["*:22"] },\n  ],\n}\n`,
    );
  });

  test("removes padding inside arrays, but not inside strings or comments", () => {
    const result = formatPolicy(`{ "hosts": [ "a [ b ]", [ ] ], /* [ c ] */ "x": [ // d\n1 ] }`);
    expect(result).toEqual({
      ok: true,
      value: `{ "hosts": ["a [ b ]", []], /* [ c ] */ "x": [ // d\n    1] }\n`,
    });
  });

  test("does not format an empty policy", () => {
    expect(formatPolicy("  \n").ok).toBe(false);
  });

  test("does not format invalid input", () => {
    expect(formatPolicy(`{ "groups": [ }`).ok).toBe(false);
  });
});

describe("serializePolicy", () => {
  test("round-trips a policy without losing data", () => {
    const { policy } = parseOrThrow(POLICY);
    const { policy: again } = parseOrThrow(serializePolicy(policy));
    expect(again).toEqual(policy);
  });

  test("keeps rules on a single line and preserves key order", () => {
    const { policy } = parseOrThrow(POLICY);
    const output = serializePolicy(policy);

    expect(output).toContain(
      `    { "action": "accept", "src": ["group:eng"], "dst": ["tag:server:22"] }`,
    );
    expect(output.indexOf(`"groups"`)).toBeLessThan(output.indexOf(`"tagOwners"`));
    expect(output.endsWith("\n")).toBe(true);
  });

  test("omits empty sections", () => {
    const { policy } = parseOrThrow(`{ "groups": { "group:eng": ["alice@"] } }`);
    const output = serializePolicy(policy);

    expect(output).toContain(`"groups"`);
    expect(output).not.toContain(`"acls"`);
    expect(output).not.toContain(`"hosts"`);
  });

  test("writes unknown keys back out", () => {
    const { policy } = parseOrThrow(POLICY);
    expect(serializePolicy(policy)).toContain(`"nodeAttrs"`);
  });

  test("drops auto approvers once both lists are empty", () => {
    const { policy } = parseOrThrow(POLICY);
    const output = serializePolicy({
      ...policy,
      autoApprovers: { routes: {}, exitNode: [], extra: {} },
    });

    expect(output).not.toContain(`"autoApprovers"`);
  });

  test("keeps the original top-level section order", () => {
    const { policy } = parseOrThrow(`{
      "ssh": [{ "action": "accept", "src": ["group:ops"], "dst": ["tag:server"], "users": ["root"] }],
      "hosts": { "office": "100.64.0.0/24" },
      "groups": { "group:eng": ["alice@"] }
    }`);
    const output = serializePolicy(policy);

    expect(output.indexOf(`"ssh"`)).toBeLessThan(output.indexOf(`"hosts"`));
    expect(output.indexOf(`"hosts"`)).toBeLessThan(output.indexOf(`"groups"`));
  });

  test("appends a section that did not exist before", () => {
    const { policy } = parseOrThrow(`{ "hosts": { "office": "100.64.0.0/24" } }`);
    const output = serializePolicy({
      ...policy,
      groups: { "group:eng": ["alice@"] },
    });

    expect(output.indexOf(`"hosts"`)).toBeLessThan(output.indexOf(`"groups"`));
  });
});

// Hand-written the way policies grow: mixed indentation, a comment above each
// rule, comments after entries, a commented-out entry and trailing commas.
const COMMENTED = `{
  // Policy for the example tailnet

  "groups": {
    "group:eng": ["alice@", "bob@"],
    "group:ops": ["carol@"]
  },
  // Exit nodes are approved without review
  "autoApprovers": {
      "exitNode": ["tag:exit"]
  },
  "hosts": {
      // CI runner
      "build": "100.64.0.10",
      "wiki": "100.64.0.11",
  },
    "acls": [
        // Engineers reach the build server
        {
          "action": "accept",
          "src": ["group:eng"],
          "dst": ["build:*"]
        },
        // Lab networks
        {
          "action": "accept",
          "src": ["group:ops"],
          "dst": [
              "192.168.10.0/24:*", // lab A
              //"192.168.11.0/24:*",
              "192.168.12.0/24:*"
          ]
        },
        // Everyone reaches the wiki
        {
          "action": "accept",
          "src": ["autogroup:member"],
          "dst": ["wiki:443"]
        },

    ],
  "ssh": [],
  "nodeAttrs": [
    { "target": ["tag:exit"], "attr": ["suggest-exit-node"] },
  ],
}
`;

const FIRST_RULE = `        // Engineers reach the build server
        {
          "action": "accept",
          "src": ["group:eng"],
          "dst": ["build:*"]
        },
`;

const LAST_RULE = `        // Everyone reaches the wiki
        {
          "action": "accept",
          "src": ["autogroup:member"],
          "dst": ["wiki:443"]
        },
`;

const LAB_DESTINATIONS = `"dst": [
              "192.168.10.0/24:*", // lab A
              //"192.168.11.0/24:*",
              "192.168.12.0/24:*"
          ]`;

function patch(change: (policy: Policy) => Policy, raw = COMMENTED) {
  const result = patchPolicy(raw, change(parseOrThrow(raw).policy));
  expect(result.rewritten).toBe(false);
  return result.value;
}

// Asserts the replacement happens exactly once, so a typo can't pass as a no-op.
function replaceOnce(text: string, search: string, replacement: string) {
  expect(text.split(search)).toHaveLength(2);
  return text.replace(search, replacement);
}

function withLabDestinations(dst: (current: string[]) => string[]) {
  return (policy: Policy) => ({
    ...policy,
    acls: policy.acls.map((rule, i) => (i === 1 ? { ...rule, dst: dst(rule.dst) } : rule)),
  });
}

describe("patchPolicy", () => {
  test("rewrites only the field of a rule that changed", () => {
    const output = patch((policy) => ({
      ...policy,
      acls: policy.acls.map((rule, i) =>
        i === 1 ? { ...rule, src: ["group:ops", "alice@"] } : rule,
      ),
    }));

    expect(output).toBe(
      replaceOnce(COMMENTED, `"src": ["group:ops"]`, `"src": ["group:ops", "alice@"]`),
    );
  });

  test("appends a rule after a trailing comma, indented like the rules before it", () => {
    const output = patch((policy) => ({
      ...policy,
      acls: [...policy.acls, { action: "accept", src: ["bob@"], dst: ["build:22"], extra: {} }],
    }));

    expect(output).toBe(
      replaceOnce(
        COMMENTED,
        LAST_RULE,
        `${LAST_RULE}        { "action": "accept", "src": ["bob@"], "dst": ["build:22"] },\n`,
      ),
    );
  });

  test.each([
    { index: 0, removed: FIRST_RULE },
    { index: 2, removed: LAST_RULE },
  ])("removes rule $index with the comment above it", ({ index, removed }) => {
    const output = patch((policy) => ({
      ...policy,
      acls: policy.acls.filter((_, i) => i !== index),
    }));

    expect(output).toBe(replaceOnce(COMMENTED, removed, ""));
  });

  test("keeps a comment separated from the removed entry by a blank line", () => {
    const output = patch((policy) => ({ ...policy, groups: {} }));

    expect(output).toBe(
      replaceOnce(
        COMMENTED,
        `  "groups": {\n    "group:eng": ["alice@", "bob@"],\n    "group:ops": ["carol@"]\n  },\n`,
        "",
      ),
    );
  });

  test("removes an entry with the comment on its line, not the one above the next", () => {
    const withoutFirst = patch(withLabDestinations((dst) => dst.slice(1)));
    expect(withoutFirst).toBe(
      replaceOnce(COMMENTED, `              "192.168.10.0/24:*", // lab A\n`, ""),
    );

    // The last entry has no comma, so the one before it loses its own.
    const withoutLast = patch(withLabDestinations((dst) => dst.slice(0, 1)));
    expect(withoutLast).toBe(
      replaceOnce(
        COMMENTED,
        `"192.168.10.0/24:*", // lab A\n              //"192.168.11.0/24:*",\n              "192.168.12.0/24:*"\n`,
        `"192.168.10.0/24:*" // lab A\n`,
      ),
    );
  });

  test("rewrites a list that loses and gains a value instead of shifting values under comments", () => {
    const output = patch(withLabDestinations((dst) => [...dst.slice(1), "192.168.13.0/24:*"]));

    expect(output).toBe(
      replaceOnce(COMMENTED, LAB_DESTINATIONS, `"dst": ["192.168.12.0/24:*", "192.168.13.0/24:*"]`),
    );
  });

  test("renames a host by moving it to the end without its comments", () => {
    const output = patch((policy) => ({
      ...policy,
      hosts: { wiki: "100.64.0.11", ci: "100.64.0.10" },
    }));

    const moved = replaceOnce(
      COMMENTED,
      `"wiki": "100.64.0.11",\n`,
      `"wiki": "100.64.0.11",\n      "ci": "100.64.0.10",\n`,
    );
    expect(output).toBe(
      replaceOnce(moved, `      // CI runner\n      "build": "100.64.0.10",\n`, ""),
    );
  });

  test("adds a group after an entry without a trailing comma", () => {
    const output = patch((policy) => setUserGroups(policy, "dave", ["group:sre"]));

    expect(output).toBe(
      replaceOnce(
        COMMENTED,
        `    "group:ops": ["carol@"]\n`,
        `    "group:ops": ["carol@"],\n    "group:sre": ["dave@"]\n`,
      ),
    );
  });

  test("fills a section that is written but empty", () => {
    const output = patch((policy) => ({
      ...policy,
      ssh: [
        { action: "accept", src: ["group:ops"], dst: ["tag:exit"], users: ["root"], extra: {} },
      ],
    }));

    expect(output).toBe(
      replaceOnce(
        COMMENTED,
        `"ssh": []`,
        `"ssh": [\n    { "action": "accept", "src": ["group:ops"], "dst": ["tag:exit"], "users": ["root"] }\n  ]`,
      ),
    );
  });

  test("rewrites a list written on one line instead of inserting into it", () => {
    const raw = `{ "acls": [{ "action": "accept", "src": ["alice@"], "dst": ["build:*"] }] }`;
    const output = patch(
      (policy) => ({
        ...policy,
        acls: [...policy.acls, { action: "accept", src: ["bob@"], dst: ["wiki:*"], extra: {} }],
      }),
      raw,
    );

    expect(output).toBe(
      `{ "acls": [\n  { "action": "accept", "src": ["alice@"], "dst": ["build:*"] },\n  { "action": "accept", "src": ["bob@"], "dst": ["wiki:*"] }\n] }`,
    );
  });

  test.each([
    { name: "an empty policy", raw: "" },
    { name: "a policy written on one line", raw: `{ "hosts": { "wiki": "100.64.0.11" } }` },
    // The patch lands in the first `hosts`, which the second overrides.
    {
      name: "a patch that would not mean the new policy",
      raw: `{\n  "hosts": {\n    "build": "100.64.0.10"\n  },\n  "hosts": {\n    "wiki": "100.64.0.11"\n  }\n}`,
    },
  ])("reports rewriting $name", ({ raw }) => {
    const { policy } = parseOrThrow(raw);
    const next = {
      ...policy,
      groups: { "group:eng": ["alice@"] },
      hosts: { ...policy.hosts, docs: "100.64.0.12" },
    };
    const result = patchPolicy(raw, next);

    expect(result.rewritten).toBe(true);
    expect(parseOrThrow(result.value).policy).toEqual(parseOrThrow(serializePolicy(next)).policy);
  });
});

describe("group membership", () => {
  test("finds the groups a user belongs to", () => {
    const { policy } = parseOrThrow(POLICY);
    expect(groupsForUser(policy, "alice")).toEqual(["group:eng"]);
    expect(groupsForUser(policy, "ops")).toEqual(["group:ops"]);
    expect(groupsForUser(policy, "nobody")).toEqual([]);
  });

  test("adds a user to a group without reordering the existing members", () => {
    const { policy } = parseOrThrow(POLICY);
    const next = setUserGroups(policy, "ops", ["group:eng", "group:ops"]);

    expect(next.groups["group:eng"]).toEqual(["alice@", "bob@", "ops@"]);
    expect(next.groups["group:ops"]).toEqual(["ops@"]);
  });

  test("removes a user from groups that are no longer selected", () => {
    const { policy } = parseOrThrow(POLICY);
    const next = setUserGroups(policy, "alice", []);

    expect(next.groups["group:eng"]).toEqual(["bob@"]);
  });

  test("creates a group that does not exist yet", () => {
    const { policy } = parseOrThrow(POLICY);
    const next = setUserGroups(policy, "alice", ["group:eng", "group:new"]);

    expect(next.groups["group:new"]).toEqual(["alice@"]);
  });

  test("is a no-op when membership does not change", () => {
    const { policy } = parseOrThrow(POLICY);
    const next = setUserGroups(policy, "alice", ["group:eng"]);

    expect(next.groups).toEqual(policy.groups);
  });
});

describe("catalog helpers", () => {
  test("suggests groups, tags, hosts and users as sources", () => {
    const { policy } = parseOrThrow(POLICY);
    const sources = policySources(policy, ["alice", "ops"]);

    expect(sources).toEqual(
      expect.arrayContaining(["group:eng", "tag:server", "office", "alice@", "ops@"]),
    );
  });

  test("suggests autogroups only where they are valid", () => {
    const { policy } = parseOrThrow(POLICY);

    expect(policySources(policy, [])).toContain("autogroup:member");
    expect(policyDestinations(policy, [])).toContain("autogroup:internet");
    expect(policyDestinations(policy, [])).not.toContain("autogroup:member");
  });

  test("normalizes user references", () => {
    expect(asUserReference("alice")).toBe("alice@");
    expect(asUserReference("alice@")).toBe("alice@");
  });
});

describe("destination ports", () => {
  test("appends :* when no port is given", () => {
    expect(withDefaultPort("tag:web")).toBe("tag:web:*");
    expect(withDefaultPort("group:eng")).toBe("group:eng:*");
    expect(withDefaultPort("autogroup:internet")).toBe("autogroup:internet:*");
    expect(withDefaultPort("alice@")).toBe("alice@:*");
    expect(withDefaultPort("office")).toBe("office:*");
    expect(withDefaultPort("*")).toBe("*:*");
    expect(withDefaultPort("100.64.0.0/24")).toBe("100.64.0.0/24:*");
  });

  test("leaves an existing port spec alone", () => {
    expect(withDefaultPort("tag:web:*")).toBe("tag:web:*");
    expect(withDefaultPort("tag:web:80")).toBe("tag:web:80");
    expect(withDefaultPort("tag:web:80,443")).toBe("tag:web:80,443");
    expect(withDefaultPort("tag:web:8000-8080")).toBe("tag:web:8000-8080");
    expect(withDefaultPort("tag:web:22,8000-8080")).toBe("tag:web:22,8000-8080");
    expect(withDefaultPort("*:*")).toBe("*:*");
  });

  test("treats a bare IPv6 address as unported", () => {
    expect(withDefaultPort("fd7a:115c:a1e0::1")).toBe("fd7a:115c:a1e0::1:*");
    expect(withDefaultPort("fd7a::1")).toBe("fd7a::1:*");
    expect(withDefaultPort("fd7a::/48")).toBe("fd7a::/48:*");
  });

  test("keeps the port of a bracketless IPv6 destination", () => {
    // Headscale splits on the last colon, so this is `fd7a::1` on port 22 and
    // appending `:*` would change which port the rule opens.
    expect(withDefaultPort("fd7a::1:22")).toBe("fd7a::1:22");
    expect(withDefaultPort("fd7a:115c:a1e0::1:80,443")).toBe("fd7a:115c:a1e0::1:80,443");
    expect(hasPortSpec("fd7a::1:22")).toBe(true);
  });

  test("leaves a bracketed IPv6 destination alone", () => {
    expect(withDefaultPort("[fd7a:115c:a1e0::1]:22")).toBe("[fd7a:115c:a1e0::1]:22");
  });

  test("trims and ignores empty input", () => {
    expect(withDefaultPort("  tag:web  ")).toBe("tag:web:*");
    expect(withDefaultPort("   ")).toBe("");
  });

  test("reports whether a port spec is present", () => {
    expect(hasPortSpec("tag:web:80")).toBe(true);
    expect(hasPortSpec("group:eng:*")).toBe(true);
    expect(hasPortSpec("100.64.0.1:22")).toBe(true);
    expect(hasPortSpec("tag:web")).toBe(false);
    expect(hasPortSpec("fd7a::1")).toBe(false);
    expect(hasPortSpec("alice@")).toBe(false);
  });
});

describe("validation", () => {
  test("accepts well-formed names", () => {
    expect(isValidGroupName("group:eng-team")).toBe(true);
    expect(isValidTagName("tag:web-01")).toBe(true);
    expect(isValidHostName("office-2")).toBe(true);
  });

  test("rejects malformed names", () => {
    expect(isValidGroupName("eng")).toBe(false);
    expect(isValidGroupName("group:")).toBe(false);
    expect(isValidGroupName("group:Eng")).toBe(false);
    expect(isValidTagName("group:eng")).toBe(false);
    expect(isValidHostName("tag:web")).toBe(false);
  });

  test("accepts only IP prefixes as routes", () => {
    expect(isValidRoute("10.0.0.0/8")).toBe(true);
    expect(isValidRoute("fd7a:115c:a1e0::/48")).toBe(true);
    expect(isValidRoute("10.0.0.1")).toBe(false);
    expect(isValidRoute("10.0.0.0/33")).toBe(false);
    expect(isValidRoute("tag:router/8")).toBe(false);
    expect(isValidRoute("10.0.0.999/8")).toBe(false);
    expect(isValidRoute("fd7a::/129")).toBe(false);
    expect(isValidRoute("fd7a::/999")).toBe(false);
  });
});
