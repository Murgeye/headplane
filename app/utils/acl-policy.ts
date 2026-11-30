import {
  applyEdits,
  createScanner,
  type Edit,
  format as formatJson,
  findNodeAtLocation,
  getNodeValue,
  type JSONPath,
  type Node,
  parseTree,
  printParseErrorCode,
  type ParseError,
  SyntaxKind,
} from "jsonc-parser";

import { scanHuJson } from "~/utils/node-info";

// A structured view over the Headscale ACL policy (HuJSON), which Headscale
// stores as an opaque string. What Headplane does not model is kept in `extra`.

// `action` is kept verbatim: rewriting an unknown action into `accept` would
// turn a rule we do not understand into one that allows traffic.
export interface AclRule {
  action: string;
  src: string[];
  dst: string[];
  proto?: string;
  extra: Record<string, unknown>;
}

export interface SshRule {
  action: string;
  src: string[];
  dst: string[];
  users: string[];
  checkPeriod?: string;
  extra: Record<string, unknown>;
}

// Ports and protocols live in `ip`, so `dst` carries no port spec. `app`
// capabilities are kept in `extra`.
export interface Grant {
  src: string[];
  dst: string[];
  ip: string[];
  // Tags of the subnet routers the traffic must go through.
  via: string[];
  extra: Record<string, unknown>;
}

export interface AutoApprovers {
  routes: Record<string, string[]>;
  exitNode: string[];
  extra: Record<string, unknown>;
}

// The SSH actions the editor offers; anything else is kept and shown as-is.
export const KNOWN_SSH_ACTIONS = ["accept", "check"];

export interface Policy {
  groups: Record<string, string[]>;
  tagOwners: Record<string, string[]>;
  hosts: Record<string, string>;
  acls: AclRule[];
  ssh: SshRule[];
  grants: Grant[];
  autoApprovers: AutoApprovers;
  // Top-level keys Headplane does not model (nodeAttrs, tests, ...)
  extra: Record<string, unknown>;
  // The order the top-level keys appeared in, so serializing keeps it.
  keyOrder: string[];
}

// `error` is the first problem with its location, `diagnostics` every problem
// as a range for the editor to mark.
type ParseFailure = { ok: false; error: string; diagnostics: PolicyDiagnostic[] };

export type ParseResult = { ok: true; policy: Policy; hasComments: boolean } | ParseFailure;

export type FormatResult = { ok: true; value: string } | { ok: false; error: string };

export interface PolicyDiagnostic {
  from: number;
  to: number;
  message: string;
}

export const EMPTY_POLICY: Policy = {
  groups: {},
  tagOwners: {},
  hosts: {},
  acls: [],
  ssh: [],
  grants: [],
  autoApprovers: { routes: {}, exitNode: [], extra: {} },
  extra: {},
  keyOrder: [],
};

const KNOWN_KEYS = ["groups", "tagOwners", "hosts", "acls", "ssh", "grants", "autoApprovers"];

export function parsePolicy(raw: string): ParseResult {
  if (raw.trim().length === 0) {
    return { ok: true, policy: structuredClone(EMPTY_POLICY), hasComments: false };
  }

  const result = parseHuJson(raw);
  if (!result.ok) return result;

  const { parsed, hasComments } = result;

  const record = parsed;
  const extra: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (!KNOWN_KEYS.includes(key)) {
      extra[key] = value;
    }
  }

  return {
    ok: true,
    hasComments,
    policy: {
      groups: toStringListMap(record.groups),
      tagOwners: toStringListMap(record.tagOwners),
      hosts: toStringMap(record.hosts),
      acls: toAclRules(record.acls),
      ssh: toSshRules(record.ssh),
      grants: toGrants(record.grants),
      autoApprovers: toAutoApprovers(record.autoApprovers),
      extra,
      keyOrder: Object.keys(record),
    },
  };
}

export function formatPolicy(raw: string): FormatResult {
  if (raw.trim().length === 0) {
    return { ok: false, error: "The policy is empty" };
  }

  const result = parseHuJson(raw);
  if (!result.ok) return result;

  // Line breaks are kept: a hand-written policy groups rules with blank lines
  // and keeps short arrays inline, and reflowing would throw both away.
  const edits = formatJson(raw, undefined, {
    eol: "\n",
    insertFinalNewline: true,
    insertSpaces: true,
    keepLines: true,
    tabSize: 2,
  });
  return { ok: true, value: trimBracketPadding(applyEdits(raw, edits)) };
}

// The formatter writes single-line arrays as `[ "a" ]`, policies use `["a"]`.
function trimBracketPadding(text: string): string {
  const tokens: { kind: SyntaxKind; offset: number; length: number }[] = [];
  const scanner = createScanner(text, false);
  for (let kind = scanner.scan(); kind !== SyntaxKind.EOF; kind = scanner.scan()) {
    tokens.push({ kind, offset: scanner.getTokenOffset(), length: scanner.getTokenLength() });
  }

  const isCode = (kind: SyntaxKind) =>
    kind !== SyntaxKind.LineBreakTrivia &&
    kind !== SyntaxKind.LineCommentTrivia &&
    kind !== SyntaxKind.BlockCommentTrivia;

  const edits: Edit[] = [];
  for (let i = 1; i < tokens.length - 1; i++) {
    const [before, space, after] = [tokens[i - 1], tokens[i], tokens[i + 1]];
    if (space.kind !== SyntaxKind.Trivia) continue;

    const isAfterOpen = before.kind === SyntaxKind.OpenBracketToken && isCode(after.kind);
    const isBeforeClose = after.kind === SyntaxKind.CloseBracketToken && isCode(before.kind);
    if (isAfterOpen || isBeforeClose) {
      edits.push({ offset: space.offset, length: space.length, content: "" });
    }
  }

  return applyEdits(text, edits);
}

type HuJsonResult =
  | { ok: true; parsed: Record<string, unknown>; hasComments: boolean }
  | ParseFailure;

function parseHuJson(raw: string): HuJsonResult {
  const errors: ParseError[] = [];
  const tree = parseTree(raw, errors, { allowTrailingComma: true });
  if (errors.length > 0) {
    const first = errors[0];
    return {
      ok: false,
      error: withLocation(raw, humanizeParseError(first), first.offset),
      diagnostics: errors.map((error) => ({
        from: error.offset,
        to: Math.min(raw.length, error.offset + Math.max(1, error.length)),
        message: humanizeParseError(error),
      })),
    };
  }

  if (tree?.type !== "object") {
    const message = "The policy must be a JSON object";
    return { ok: false, error: message, diagnostics: [{ from: 0, to: raw.length, message }] };
  }

  return {
    ok: true,
    parsed: getNodeValue(tree) as Record<string, unknown>,
    hasComments: scanHuJson(raw).hasComments,
  };
}

function humanizeParseError(error: ParseError): string {
  return printParseErrorCode(error.error).replace(
    /([a-z])([A-Z])/g,
    (_, last, next) => `${last} ${next.toLowerCase()}`,
  );
}

function withLocation(raw: string, message: string, offset: number): string {
  const before = raw.slice(0, offset);
  const line = before.split(/\r\n|\r|\n/).length;
  const lastLineBreak = Math.max(before.lastIndexOf("\n"), before.lastIndexOf("\r"));
  const column = offset - lastLineBreak;
  return `${message} at line ${line}, column ${column}`;
}

export function serializePolicy(policy: Policy): string {
  return `${format(toDocument(policy), "")}\n`;
}

// The policy as the plain object `serializePolicy` writes out.
function toDocument(policy: Policy): Record<string, unknown> {
  const sections: Record<string, unknown> = {};

  // Insertion order is preserved so an edit does not reshuffle the rest.
  if (Object.keys(policy.groups).length > 0) sections.groups = policy.groups;
  if (Object.keys(policy.tagOwners).length > 0) sections.tagOwners = policy.tagOwners;
  if (Object.keys(policy.hosts).length > 0) sections.hosts = policy.hosts;
  if (policy.acls.length > 0) sections.acls = policy.acls.map(compactAclRule);
  if (policy.ssh.length > 0) sections.ssh = policy.ssh.map(compactSshRule);
  if (policy.grants.length > 0) sections.grants = policy.grants.map(compactGrant);
  const autoApprovers = compactAutoApprovers(policy.autoApprovers);
  if (Object.keys(autoApprovers).length > 0) sections.autoApprovers = autoApprovers;
  for (const [key, value] of Object.entries(policy.extra)) {
    sections[key] = value;
  }

  const out: Record<string, unknown> = {};
  for (const key of policy.keyOrder) {
    if (key in sections) {
      out[key] = sections[key];
    }
  }
  // Sections that did not exist before are appended.
  for (const [key, value] of Object.entries(sections)) {
    if (!(key in out)) {
      out[key] = value;
    }
  }

  return out;
}

// MARK: Patching

// Writes `next` into `raw` by editing only the values that changed, so
// comments and layout elsewhere survive. `rewritten` is set when the whole
// policy had to be written out again, which drops every comment.
export function patchPolicy(raw: string, next: Policy): { value: string; rewritten: boolean } {
  const rewrite = { value: serializePolicy(next), rewritten: true };
  const parsed = parsePolicy(raw);
  const root = parseTree(raw, [], { allowTrailingComma: true });
  if (!parsed.ok || root?.type !== "object") {
    return rewrite;
  }

  const target = toDocument(next);
  const ops: PatchOp[] = [];
  diff(raw, root, [], toDocument(parsed.policy), target, ops);

  let text = raw;
  for (const op of ops) {
    const patched = applyOp(text, op);
    if (patched === undefined) return rewrite;
    text = patched;
  }

  // An ACL patched into the wrong place could open access, so the result has
  // to mean exactly what `next` means.
  const check = parsePolicy(text);
  if (!check.ok || !isEqual(toDocument(check.policy), target)) {
    return rewrite;
  }
  // Replacing the root keeps none of the comments.
  const rewritten = ops.some((op) => op.kind === "replace" && op.path.length === 0);
  return { value: text, rewritten };
}

// `key` is set when appending to an object, `index` when removing from an array.
type PatchOp =
  | { kind: "replace"; path: JSONPath; value: unknown }
  | { kind: "append"; path: JSONPath; key?: string; value: unknown }
  | { kind: "remove"; path: JSONPath; key?: string; index?: number };

// Descends while both sides keep their shape and emits the smallest edits.
// Appending or removing entries needs one entry per line; otherwise the whole
// container is rewritten.
function diff(
  text: string,
  node: Node,
  path: JSONPath,
  prev: unknown,
  next: unknown,
  ops: PatchOp[],
) {
  if (isEqual(prev, next)) return;
  const replace = () => ops.push({ kind: "replace", path, value: next });

  if (isRecord(prev) && isRecord(next) && node.type === "object") {
    const props = new Map((node.children ?? []).map((prop) => [propertyKey(prop), prop]));
    const nested: PatchOp[] = [];
    let removed = 0;
    let appended = 0;

    for (const key of Object.keys(prev)) {
      if (!Object.hasOwn(next, key) && props.has(key)) {
        nested.push({ kind: "remove", path, key });
        removed++;
      }
    }
    for (const [key, value] of Object.entries(next)) {
      const valueNode = props.get(key)?.children?.[1];
      if (!valueNode) {
        nested.push({ kind: "append", path, key, value });
        appended++;
      } else if (!Object.hasOwn(prev, key)) {
        // Written, but not in the model, like an empty `"ssh": []`.
        nested.push({ kind: "replace", path: [...path, key], value });
      } else {
        diff(text, valueNode, [...path, key], prev[key], value, nested);
      }
    }

    const structural = removed + appended > 0;
    if (structural && (props.size === removed || !isOnePerLine(text, node))) {
      replace();
    } else {
      ops.push(...nested);
    }
    return;
  }

  const children = node.children ?? [];
  if (
    Array.isArray(prev) &&
    Array.isArray(next) &&
    node.type === "array" &&
    children.length === prev.length &&
    next.length > 0
  ) {
    // Rules are edited in place. Values are only ever removed or appended, so
    // pairing them by position would shift them under the comments.
    if (prev.length === next.length && !prev.some(isPrimitive)) {
      prev.forEach((entry, index) =>
        diff(text, children[index], [...path, index], entry, next[index], ops),
      );
      return;
    }

    if (isOnePerLine(text, node)) {
      if (next.length === prev.length + 1 && isEqual(prev, next.slice(0, -1))) {
        ops.push({ kind: "append", path, value: next[prev.length] });
        return;
      }

      const index = prev.findIndex((entry, i) => !isEqual(entry, next[i]));
      if (next.length === prev.length - 1 && isEqual(prev.toSpliced(index, 1), next)) {
        ops.push({ kind: "remove", path, index });
        return;
      }
    }
  }

  replace();
}

function applyOp(text: string, op: PatchOp): string | undefined {
  const root = parseTree(text, [], { allowTrailingComma: true });
  const node = root && findNodeAtLocation(root, op.path);
  if (!node) return undefined;

  if (op.kind === "replace") {
    const inline = node.parent?.type === "array";
    const value = format(op.value, lineIndent(text, node.offset), inline);
    return applyEdits(text, [{ offset: node.offset, length: node.length, content: value }]);
  }

  const children = node.children ?? [];
  if (op.kind === "remove") {
    const index =
      op.key === undefined
        ? (op.index ?? -1)
        : children.findIndex((prop) => propertyKey(prop) === op.key);
    const child = children[index];
    if (!child) return undefined;
    const before = lineAfter(text, index === 0 ? node.offset + 1 : end(children[index - 1]));
    const after = lineAfter(text, end(child));
    if (!before || !after) return undefined;

    // The entry takes its own line and the comments directly above it, up to
    // a blank line.
    let start = before.end;
    for (let line = start; line < child.offset;) {
      const eol = text.indexOf("\n", line);
      if (eol < 0 || eol >= child.offset) break;
      if (text.slice(line, eol).trim() === "") start = eol + 1;
      line = eol + 1;
    }

    const edits: Edit[] = [{ offset: start, length: after.end - start, content: "" }];
    // Removing the last entry leaves the one before it last.
    if (after.comma === undefined && before.comma !== undefined) {
      edits.push({ offset: before.comma, length: 1, content: "" });
    }
    return applyEdits(text, edits);
  }

  const last = children.at(-1);
  const after = last && lineAfter(text, end(last));
  if (!after) return undefined;
  const indent = lineIndent(text, last.offset);
  const entry =
    op.key === undefined
      ? format(op.value, indent, true)
      : `${JSON.stringify(op.key)}: ${format(op.value, indent)}`;

  // Follow the file: a trailing comma stays a trailing comma.
  if (after.comma !== undefined) {
    return applyEdits(text, [{ offset: after.end, length: 0, content: `${indent}${entry},\n` }]);
  }
  return applyEdits(text, [
    { offset: end(last), length: 0, content: "," },
    { offset: after.end, length: 0, content: `${indent}${entry}\n` },
  ]);
}

// Whether every entry starts on its own line and the line ends after it.
function isOnePerLine(text: string, node: Node): boolean {
  const children = node.children ?? [];
  const open = lineAfter(text, node.offset + 1);
  return (
    children.length > 0 &&
    open !== undefined &&
    open.comma === undefined &&
    children.every((child) => lineAfter(text, end(child)) !== undefined)
  );
}

// From `from`, skips a comma, spaces and comments up to the end of the line.
// `end` is where the next line starts; undefined if a value comes first.
function lineAfter(text: string, from: number): { end: number; comma?: number } | undefined {
  const scanner = createScanner(text, false);
  scanner.setPosition(from);
  let comma: number | undefined;

  for (;;) {
    switch (scanner.scan()) {
      case SyntaxKind.Trivia:
      case SyntaxKind.LineCommentTrivia:
      case SyntaxKind.BlockCommentTrivia:
        continue;
      case SyntaxKind.CommaToken:
        if (comma !== undefined) return undefined;
        comma = scanner.getTokenOffset();
        continue;
      case SyntaxKind.LineBreakTrivia:
        return { end: scanner.getTokenOffset() + scanner.getTokenLength(), comma };
      default:
        return undefined;
    }
  }
}

function lineIndent(text: string, offset: number): string {
  const start = text.lastIndexOf("\n", offset - 1) + 1;
  return /^[ \t]*/.exec(text.slice(start, offset))?.[0] ?? "";
}

function end(node: Node): number {
  return node.offset + node.length;
}

function propertyKey(prop: Node): unknown {
  return prop.children?.[0]?.value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function isEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a)) {
    return Array.isArray(b) && a.length === b.length && a.every((v, i) => isEqual(v, b[i]));
  }
  if (isRecord(a) && isRecord(b)) {
    const keys = Object.keys(a);
    return (
      keys.length === Object.keys(b).length &&
      keys.every((key) => Object.hasOwn(b, key) && isEqual(a[key], b[key]))
    );
  }
  return false;
}

// MARK: Catalog helpers

export function policySources(policy: Policy, users: string[]): string[] {
  return unique([
    "*",
    "autogroup:member",
    "autogroup:admin",
    ...Object.keys(policy.groups),
    ...Object.keys(policy.tagOwners),
    ...Object.keys(policy.hosts),
    ...users.map(asUserReference),
  ]);
}

// Destinations without their port spec; the rule editor appends it.
export function policyDestinations(policy: Policy, users: string[]): string[] {
  return unique([
    "*",
    "autogroup:internet",
    "autogroup:self",
    ...Object.keys(policy.groups),
    ...Object.keys(policy.tagOwners),
    ...Object.keys(policy.hosts),
    ...users.map(asUserReference),
  ]);
}

// Headscale references users as "name@" in policies.
export function asUserReference(user: string): string {
  return user.endsWith("@") ? user : `${user}@`;
}

// `*`, a single port, a range, or a comma separated list of either.
const PORT_SPEC = /^(\*|\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)$/;

// Headscale splits a destination on its *last* colon, so `fd7a::1:22` is
// `fd7a::1` on port 22. The tail only counts as a port when what precedes it is
// a destination in its own right, which keeps `fd7a::1` (head `fd7a:`) intact.
export function hasPortSpec(destination: string): boolean {
  const lastColon = destination.lastIndexOf(":");
  if (lastColon <= 0 || lastColon === destination.length - 1) {
    return false;
  }

  if (!PORT_SPEC.test(destination.slice(lastColon + 1))) {
    return false;
  }

  return isCompleteDestination(destination.slice(0, lastColon));
}

const ALIAS_PREFIXES = ["tag:", "group:", "autogroup:"];

// Only a prefixed alias or an IPv6 address carries an inner colon.
function isCompleteDestination(value: string): boolean {
  if (value.length === 0 || value.endsWith(":")) {
    return false;
  }

  if (ALIAS_PREFIXES.some((prefix) => value.startsWith(prefix)) || !value.includes(":")) {
    return true;
  }

  // Headscale does not accept the bracketed form, but a hand-written policy
  // may use it and appending a port would only make it worse.
  if (value.startsWith("[") && value.endsWith("]")) {
    return isIpv6(value.slice(1, -1));
  }

  return isIpv6(value);
}

const IPV6_GROUP = /^[0-9a-fA-F]{1,4}$/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

// Enough to tell an address or prefix apart from an alias, not a validator.
function isIpv6(value: string): boolean {
  const [address, prefixLength, ...rest] = value.split("/");
  if (rest.length > 0 || (prefixLength !== undefined && !/^\d{1,3}$/.test(prefixLength))) {
    return false;
  }

  const halves = address.split("::");
  if (halves.length > 2) {
    return false;
  }

  const groups = halves.flatMap((half) => (half.length === 0 ? [] : half.split(":")));
  if (groups.length === 0) {
    // The unspecified address, `::`.
    return halves.length === 2;
  }

  const last = groups[groups.length - 1];
  const head = IPV4.test(last) ? groups.slice(0, -1) : groups;
  if (!head.every((group) => IPV6_GROUP.test(group))) {
    return false;
  }

  // An embedded IPv4 tail fills the last two groups.
  const width = IPV4.test(last) ? head.length + 2 : groups.length;
  return halves.length === 2 ? width <= 7 : width === 8;
}

// Headscale rejects a destination without a port, so one gets `:*`.
export function withDefaultPort(destination: string): string {
  const trimmed = destination.trim();
  if (trimmed.length === 0 || hasPortSpec(trimmed)) {
    return trimmed;
  }

  return `${trimmed}:*`;
}

export function groupsForUser(policy: Policy, userName: string): string[] {
  const reference = asUserReference(userName);
  return Object.entries(policy.groups)
    .filter(([, members]) => members.includes(reference) || members.includes(userName))
    .map(([group]) => group)
    .sort();
}

export function setUserGroups(policy: Policy, userName: string, groups: string[]): Policy {
  const reference = asUserReference(userName);
  const next: Record<string, string[]> = {};

  for (const [group, members] of Object.entries(policy.groups)) {
    const isMember = members.includes(reference) || members.includes(userName);
    const shouldBeMember = groups.includes(group);

    if (isMember === shouldBeMember) {
      // Leave the member list untouched so the policy diff stays minimal.
      next[group] = members;
      continue;
    }

    next[group] = shouldBeMember
      ? [...members, reference]
      : members.filter((member) => member !== reference && member !== userName);
  }

  // Groups that don't exist yet are created with this user as the only member.
  for (const group of groups) {
    if (!(group in next)) {
      next[group] = [reference];
    }
  }

  return { ...policy, groups: next };
}

// MARK: Validation

export function isValidGroupName(name: string): boolean {
  return /^group:[a-z0-9][a-z0-9-]*$/.test(name);
}

export function isValidTagName(name: string): boolean {
  return /^tag:[a-z0-9][a-z0-9-]*$/.test(name);
}

export function isValidHostName(name: string): boolean {
  return /^[a-z0-9][a-z0-9-]*$/.test(name);
}

export function isValidRoute(route: string): boolean {
  const [address, prefixLength, ...rest] = route.split("/");
  if (rest.length > 0 || prefixLength === undefined || !/^\d{1,3}$/.test(prefixLength)) {
    return false;
  }

  if (IPV4.test(address)) {
    return Number(prefixLength) <= 32 && address.split(".").every((octet) => Number(octet) <= 255);
  }

  return isIpv6(route) && Number(prefixLength) <= 128;
}

// MARK: Internals

function toStringListMap(value: unknown): Record<string, string[]> {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }

  const out: Record<string, string[]> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    out[key] = toStringList(entry);
  }
  return out;
}

function toStringMap(value: unknown): Record<string, string> {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }

  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (typeof entry === "string") {
      out[key] = entry;
    }
  }
  return out;
}

function toStringList(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((entry): entry is string => typeof entry === "string");
}

const ACL_RULE_KEYS = ["action", "src", "dst", "proto"];
const SSH_RULE_KEYS = ["action", "src", "dst", "users", "checkPeriod"];
const GRANT_KEYS = ["src", "dst", "ip", "via"];
const AUTO_APPROVER_KEYS = ["routes", "exitNode"];

function toAclRules(value: unknown): AclRule[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .filter((entry): entry is Record<string, unknown> => entry != null && typeof entry === "object")
    .map((entry) => {
      const rule: AclRule = {
        action: typeof entry.action === "string" ? entry.action : "accept",
        src: toStringList(entry.src),
        dst: toStringList(entry.dst),
        extra: extraKeys(entry, ACL_RULE_KEYS),
      };
      if (typeof entry.proto === "string" && entry.proto.length > 0) {
        rule.proto = entry.proto;
      }
      return rule;
    });
}

function toSshRules(value: unknown): SshRule[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .filter((entry): entry is Record<string, unknown> => entry != null && typeof entry === "object")
    .map((entry) => {
      const rule: SshRule = {
        action: typeof entry.action === "string" ? entry.action : "accept",
        src: toStringList(entry.src),
        dst: toStringList(entry.dst),
        users: toStringList(entry.users),
        extra: extraKeys(entry, SSH_RULE_KEYS),
      };
      if (typeof entry.checkPeriod === "string" && entry.checkPeriod.length > 0) {
        rule.checkPeriod = entry.checkPeriod;
      }
      return rule;
    });
}

function toGrants(value: unknown): Grant[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .filter((entry): entry is Record<string, unknown> => entry != null && typeof entry === "object")
    .map((entry) => ({
      src: toStringList(entry.src),
      dst: toStringList(entry.dst),
      ip: toStringList(entry.ip),
      via: toStringList(entry.via),
      extra: extraKeys(entry, GRANT_KEYS),
    }));
}

function toAutoApprovers(value: unknown): AutoApprovers {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    return { routes: {}, exitNode: [], extra: {} };
  }

  const record = value as Record<string, unknown>;
  return {
    routes: toStringListMap(record.routes),
    exitNode: toStringList(record.exitNode),
    extra: extraKeys(record, AUTO_APPROVER_KEYS),
  };
}

// Fields with no editor — `srcPosture`, `acceptEnv` — ride along untouched.
function extraKeys(entry: Record<string, unknown>, known: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(entry)) {
    if (!known.includes(key)) {
      out[key] = value;
    }
  }
  return out;
}

function compactAclRule(rule: AclRule): Record<string, unknown> {
  const out: Record<string, unknown> = { action: rule.action, src: rule.src, dst: rule.dst };
  if (rule.proto) out.proto = rule.proto;
  return { ...out, ...rule.extra };
}

function compactSshRule(rule: SshRule): Record<string, unknown> {
  const out: Record<string, unknown> = {
    action: rule.action,
    src: rule.src,
    dst: rule.dst,
    users: rule.users,
  };
  if (rule.checkPeriod) out.checkPeriod = rule.checkPeriod;
  return { ...out, ...rule.extra };
}

function compactGrant(grant: Grant): Record<string, unknown> {
  const out: Record<string, unknown> = { src: grant.src, dst: grant.dst };
  if (grant.ip.length > 0) out.ip = grant.ip;
  if (grant.via.length > 0) out.via = grant.via;
  return { ...out, ...grant.extra };
}

function compactAutoApprovers(approvers: AutoApprovers): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (Object.keys(approvers.routes).length > 0) out.routes = approvers.routes;
  if (approvers.exitNode.length > 0) out.exitNode = approvers.exitNode;
  return { ...out, ...approvers.extra };
}

function unique(values: string[]): string[] {
  return Array.from(new Set(values.filter((value) => value.length > 0)));
}

// Rules wider than this are broken across multiple lines.
const INLINE_WIDTH = 120;

// Keeps arrays of primitives, and short rule objects, on one line, the way
// Tailscale and Headscale policy examples are written.
// `indent` is that of the line the value starts on.
function format(value: unknown, indent: string, allowInline = false): string {
  const inner = `${indent}  `;

  if (Array.isArray(value)) {
    if (value.length === 0) {
      return "[]";
    }
    if (value.every(isPrimitive)) {
      return `[${value.map((entry) => JSON.stringify(entry)).join(", ")}]`;
    }
    // Rules live inside arrays, and those are the objects worth inlining.
    const entries = value.map((entry) => `${inner}${format(entry, inner, true)}`);
    return `[\n${entries.join(",\n")}\n${indent}]`;
  }

  if (value != null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      return "{}";
    }

    const inline = allowInline ? inlineObject(entries) : undefined;
    if (inline !== undefined && indent.length + inline.length <= INLINE_WIDTH) {
      return inline;
    }

    const body = entries.map(
      ([key, entry]) => `${inner}${JSON.stringify(key)}: ${format(entry, inner)}`,
    );
    return `{\n${body.join(",\n")}\n${indent}}`;
  }

  return JSON.stringify(value);
}

// Returns undefined when the object has to be expanded.
function inlineObject(entries: [string, unknown][]): string | undefined {
  const parts: string[] = [];
  for (const [key, value] of entries) {
    if (isPrimitive(value)) {
      parts.push(`${JSON.stringify(key)}: ${JSON.stringify(value)}`);
      continue;
    }
    if (Array.isArray(value) && value.every(isPrimitive)) {
      parts.push(
        `${JSON.stringify(key)}: [${value.map((entry) => JSON.stringify(entry)).join(", ")}]`,
      );
      continue;
    }
    return undefined;
  }

  return `{ ${parts.join(", ")} }`;
}

function isPrimitive(value: unknown): boolean {
  return value === null || typeof value !== "object";
}
