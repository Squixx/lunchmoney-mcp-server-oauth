// OAuth scopes and what the limited one may do.
//
// Every token carries one of two scopes (see oauth.mjs):
//   lunchmoney:full     — every upstream tool, unchanged.
//   lunchmoney:limited  — organise the books, never change money: read
//                         everything, recategorise, tag, rename payees,
//                         review, split, group, edit categories, tags and
//                         budgets. No amounts, dates, currencies or account
//                         moves on a transaction, no new transactions, no
//                         deletes, no accounts, crypto, balance history,
//                         settings or attachments.
//
// Meant for an agent that reads untrusted text (web pages, mail, payees
// anyone can set by paying you): a prompt injection through a limited token
// can at worst mislabel transactions, not rewrite what they were.
//
// Two layers, both fail closed:
//   1. applyScope() removes every tool outside the allowlist from the
//      per-request McpServer, so tools/list doesn't show it and tools/call
//      answers "tool not found".
//   2. checkLimitedCall() rejects a call to an allowed write tool that
//      carries an argument outside its field allowlist, before upstream
//      sees it. Rejected, not stripped: a silently dropped `amount` would
//      look to the client like a successful edit.
// Both are allowlists, so a tool or field a future upstream adds stays out
// of the limited scope until it is listed here.

export const SCOPE_FULL = "lunchmoney:full";
export const SCOPE_LIMITED = "lunchmoney:limited";
export const SCOPES = [SCOPE_FULL, SCOPE_LIMITED];

// Write tools a limited token may call. Every get_* tool is allowed too.
const LIMITED_WRITE_TOOLS = new Set([
  "update_transaction",
  "update_transactions_bulk",
  "split_transaction",
  "unsplit_transaction",
  "create_transaction_group",
  "create_category",
  "update_category",
  "create_tag",
  "update_tag",
  "upsert_budget",
  "remove_budget",
  "trigger_plaid_fetch",
]);

export const limitedToolAllowed = (name) =>
  typeof name === "string" && (name.startsWith("get_") || LIMITED_WRITE_TOOLS.has(name));

// Transaction fields a limited token may write. Left out on purpose:
// amount, date, currency (what happened), plaid_account_id and
// manual_account_id (moving a transaction shifts two balances), and
// external_id.
const TXN_FIELDS = new Set([
  "payee",
  "notes",
  "category_id",
  "tag_ids",
  "additional_tag_ids",
  "status",
  "recurring_id",
  "custom_metadata",
]);

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const extraKeys = (obj, allowed) => Object.keys(obj).filter((k) => !allowed.has(k));

// Per write tool: returns the first disallowed field path, or null. Tools
// not listed here take their upstream arguments as they are.
const ARG_CHECKS = {
  update_transaction: (a) => {
    const top = extraKeys(a, new Set(["transaction_id", "update", "update_balance"]));
    if (top.length) return top[0];
    if (!isObject(a.update)) return null; // upstream validation rejects it
    const bad = extraKeys(a.update, TXN_FIELDS);
    return bad.length ? `update.${bad[0]}` : null;
  },
  update_transactions_bulk: (a) => {
    const top = extraKeys(a, new Set(["transactions"]));
    if (top.length) return top[0];
    if (!Array.isArray(a.transactions)) return null;
    const allowed = new Set([...TXN_FIELDS, "id"]);
    for (const [i, t] of a.transactions.entries()) {
      if (!isObject(t)) continue;
      const bad = extraKeys(t, allowed);
      if (bad.length) return `transactions[${i}].${bad[0]}`;
    }
    return null;
  },
  // Child amounts and dates are allowed: upstream requires the children to
  // add up to the parent, so a split can't change the total, and a credit
  // card statement split needs each purchase's own date.
};

// Returns null when a limited token may make this call, else the reason.
export function checkLimitedCall(name, args) {
  if (!limitedToolAllowed(name)) return `tool ${name} is not available with the ${SCOPE_LIMITED} scope`;
  const check = ARG_CHECKS[name];
  const bad = check && isObject(args) ? check(args) : null;
  return bad ? `field ${bad} is not writable with the ${SCOPE_LIMITED} scope` : null;
}

// Strips a per-request McpServer down to what `scope` may use. Throws rather
// than serving the full tool set when it can't (an SDK change that renames
// the internal registry must break the limited scope loudly, not open it).
export function applyScope(mcpServer, scope) {
  if (scope === SCOPE_FULL) return;
  if (scope !== SCOPE_LIMITED) throw new Error(`unknown scope: ${scope}`);
  const tools = mcpServer._registeredTools;
  if (!isObject(tools) || Object.keys(tools).length === 0)
    throw new Error("cannot apply limited scope: McpServer tool registry not found");
  for (const [name, tool] of Object.entries(tools)) {
    if (limitedToolAllowed(name)) continue;
    if (typeof tool?.remove !== "function") throw new Error(`cannot remove tool ${name} for limited scope`);
    tool.remove();
  }
  if (Object.keys(mcpServer._registeredTools).some((n) => !limitedToolAllowed(n)))
    throw new Error("limited scope still exposes a disallowed tool");
}
