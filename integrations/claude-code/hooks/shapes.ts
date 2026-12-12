// Credential shapes in free text: the tripwire's half of warden's value-shape
// rules (internal/classify/rules.go).
//
// warden checks a whole env value with an anchored prefix. Tool output is free
// text, so each rule here is the same prefix, unanchored, followed by enough of
// a body to be a credential rather than a mention of one. Rule names are
// warden's own, so `warden classify` and this file call a thing the same name.
// Every prefix in rules.go must appear in PREFIXES below; a Go test
// (internal/classify/mod_parity_test.go) fails when one does not.
//
// Pure: nothing here touches `$`. The engine follows `$` only within
// register.tsx.

export type Confidence = 'live' | 'test'

export type Redaction = 'live' | 'all' | 'off'

// `potential`: found by what a field is called, not by the value's own format.
export type Finding = { rule: string; label: string; confidence: Confidence; potential?: true }

// One place a rule matched: the part to replace and what to call it.
type Span = { start: number; end: number; confidence: Confidence }

// Every rule finds its spans in one pass over the text, in order and without
// overlap. Each must be linear in the text's length: a tool result can be
// megabytes, and a scan that backtracks stalls the session it runs in.
type Rule = {
  rule: string
  label: string
  find: (text: string) => Span[]
  // Runs only where the caller asks for potential keys: see redact.
  potential?: true
}

// A rule from a global regex. `judge` names a match, or rejects it as a
// placeholder; `secret` picks the part to replace, the whole match by default.
function byRegex(
  re: RegExp,
  judge: (m: RegExpExecArray) => Confidence | undefined,
  secret?: (m: RegExpExecArray) => { start: number; end: number },
): (text: string) => Span[] {
  return text => {
    const spans: Span[] = []
    re.lastIndex = 0
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const confidence = judge(m)
      if (confidence === undefined) continue
      spans.push({ ...(secret?.(m) ?? { start: m.index, end: m.index + m[0].length }), confidence })
    }
    return spans
  }
}

// Every prefix warden's rules.go recognises, with the body that follows it.
const PREFIXES: ReadonlyArray<{ prefix: string; body: string; rule: string; label: string; confidence: Confidence }> = [
  { prefix: 'sk_live_', body: '[A-Za-z0-9]{16,}', rule: 'shape:stripe-live', label: 'a Stripe live key', confidence: 'live' },
  { prefix: 'rk_live_', body: '[A-Za-z0-9]{16,}', rule: 'shape:stripe-restricted', label: 'a Stripe restricted key', confidence: 'live' },
  { prefix: 'sk_test_', body: '[A-Za-z0-9]{16,}', rule: 'shape:stripe-test', label: 'a Stripe test key', confidence: 'test' },
  { prefix: 'github_pat_', body: '[A-Za-z0-9_]{22,}', rule: 'shape:github-pat', label: 'a GitHub token', confidence: 'live' },
  { prefix: 'ghp_', body: '[A-Za-z0-9]{36}(?![A-Za-z0-9])', rule: 'shape:github-pat', label: 'a GitHub token', confidence: 'live' },
  { prefix: 'gho_', body: '[A-Za-z0-9]{36}(?![A-Za-z0-9])', rule: 'shape:github-oauth', label: 'a GitHub OAuth token', confidence: 'live' },
  { prefix: 'ghs_', body: '[A-Za-z0-9]{36}(?![A-Za-z0-9])', rule: 'shape:github-server', label: 'a GitHub server token', confidence: 'live' },
  { prefix: 'xoxb-', body: '[A-Za-z0-9-]{10,}', rule: 'shape:slack-bot', label: 'a Slack bot token', confidence: 'live' },
  { prefix: 'xoxp-', body: '[A-Za-z0-9-]{10,}', rule: 'shape:slack-user', label: 'a Slack user token', confidence: 'live' },
  { prefix: 'xapp-', body: '[A-Za-z0-9-]{10,}', rule: 'shape:slack-app', label: 'a Slack app token', confidence: 'live' },
  { prefix: 'AKIA', body: '[A-Z0-9]{16}(?![A-Z0-9])', rule: 'shape:aws-access-key', label: 'an AWS access key', confidence: 'live' },
  { prefix: 'ASIA', body: '[A-Z0-9]{16}(?![A-Z0-9])', rule: 'shape:aws-temp-key', label: 'an AWS temporary key', confidence: 'live' },
]

// The server of an MCP tool's wire name, `mcp__<server>__<tool>`; undefined for
// any other tool.
export function mcpServer(tool: string): string | undefined {
  if (!tool.startsWith('mcp__')) return undefined
  const rest = tool.slice('mcp__'.length)
  const end = rest.indexOf('__')
  return end <= 0 ? undefined : rest.slice(0, end)
}

// The engine spells a server into a tool name with every character outside
// [A-Za-z0-9_-] as `_`, so `claude.ai Figma` and `claude_ai_Figma` are one.
function serverKey(name: string): string {
  return name.trim().replace(/[^A-Za-z0-9_-]/g, '_').toLowerCase()
}

// Whether a tool's output is scanned for potential keys: an MCP server's,
// unless the person listed that server as one they trust with its own values.
export function scansForPotentialKeys(tool: string, trusted: string): boolean {
  const server = mcpServer(tool)
  if (server === undefined) return false
  const listed = trusted.split(',').map(serverKey).filter(s => s !== '')
  return !listed.includes(serverKey(server))
}

// Passwords that every .env.example and README carries; a URL with one of these
// in it is documentation, not a leak.
const PLACEHOLDERS = new Set([
  'password', 'pass', 'passwd', 'secret', 'changeme', 'xxx', 'xxxx', 'xxxxxx', '***', '****',
  'pw', 'pwd', 'example', 'your_password', 'yourpassword', 'mypassword',
])

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '[::1]', 'host.docker.internal'])

function isPlaceholder(password: string): boolean {
  const lower = password.toLowerCase()
  return PLACEHOLDERS.has(lower) ||
    /^[*x]+$/i.test(password) ||
    /^<.*>$/.test(password) ||
    /^\$\{.*\}$/.test(password) ||
    /^\{\{.*\}\}$/.test(password) ||
    password === '%s'
}

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

// A PEM label is short; bounding it keeps a run of capitals after BEGIN from
// being retried at every length.
const PEM_BEGIN = /-----BEGIN ([A-Z0-9 ]{0,40})PRIVATE KEY( BLOCK)?-----/g
const PEM_END = /-----END ([A-Z0-9 ]{0,40})PRIVATE KEY( BLOCK)?-----/g
// What a key's body can hold, including an encrypted key's Proc-Type and
// DEK-Info headers and the written-out \n of an escaped block.
const PEM_BODY = /[A-Za-z0-9+/=\s\\:,.-]*/y
// An END this far past its BEGIN belongs to something else; a PGP key with
// subkeys is a few kilobytes.
const PEM_REACH = 64 * 1024

// Private keys, found without a backtracking search for END: every END marker
// is indexed once, and each BEGIN takes the next END with its label. A key cut
// off before its END is taken to the end of its body.
function pemSpans(text: string): Span[] {
  const ends = new Map<string, number[]>()
  for (const m of text.matchAll(PEM_END)) {
    const label = `${m[1] ?? ''}|${m[2] ?? ''}`
    const list = ends.get(label)
    if (list === undefined) ends.set(label, [m.index + m[0].length])
    else list.push(m.index + m[0].length)
  }
  const cursors = new Map<string, number>()
  const spans: Span[] = []
  let last = 0
  for (const m of text.matchAll(PEM_BEGIN)) {
    if (m.index < last) continue
    const label = `${m[1] ?? ''}|${m[2] ?? ''}`
    const list = ends.get(label) ?? []
    let i = cursors.get(label) ?? 0
    while (i < list.length && (list[i] ?? 0) <= m.index) i++
    cursors.set(label, i)
    const end = list[i]
    let stop: number
    if (end !== undefined && end - m.index <= PEM_REACH) {
      stop = end
    } else {
      PEM_BODY.lastIndex = m.index + m[0].length
      PEM_BODY.exec(text)
      stop = PEM_BODY.lastIndex
    }
    spans.push({ start: m.index, end: stop, confidence: 'live' })
    last = stop
  }
  return spans
}

const RULES: readonly Rule[] = [
  // Private keys only. warden's `-----BEGIN` is right for an env value, but in
  // tool output `openssl x509` and `curl -v` print public certificates all day.
  // PGP's PRIVATE KEY BLOCK counts.
  { rule: 'shape:pem-block', label: 'a private key', find: pemSpans },
  ...PREFIXES.map(({ prefix, body, rule, label, confidence }) => ({
    rule,
    label,
    // No boundary in front: a value follows `\n` in JSON-escaped output and
    // `%3D` in a URL, and both put a word character right before it. Each
    // prefix is distinctive enough to stand alone, and each body either
    // succeeds or stops at the first character it cannot take.
    find: byRegex(new RegExp(`${escape(prefix)}${body}`, 'g'), () => confidence),
  })),
  {
    rule: 'shape:jwt',
    label: 'a JWT',
    // `eyJ` is warden's prefix: base64 of `{"`. Three dotted parts make it a
    // token. It starts only where a token can, after a character outside the
    // alphabet or a JSON escape like \n: starting inside a run of eyJeyJeyJ
    // would rescan the run from every position, which is quadratic.
    find: byRegex(
      /(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
      () => 'test',
    ),
  },
  {
    rule: 'shape:url-userinfo',
    label: 'a URL with a password in it',
    // Every part is bounded, so a run of dotted words is not tried as a
    // scheme from each dot to the end. The password runs to the last @ before
    // the host, as URL parsers read it, so one containing a raw @ goes whole.
    find: byRegex(
      /\b[a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/[^\s/@:]{1,256}:([^\s/]{1,512})@([^\s/:?#@]{1,253})/g,
      m => {
        const password = m[1] ?? ''
        if (isPlaceholder(password)) return undefined
        return LOCAL_HOSTS.has((m[2] ?? '').toLowerCase()) ? 'test' : 'live'
      },
      // Only the password goes; the scheme, user and host are what make the
      // output useful, and they are not the secret.
      m => {
        const password = m[1] ?? ''
        const start = m.index + m[0].lastIndexOf(`:${password}@`) + 1
        return { start, end: start + password.length }
      },
    ),
  },
]

// What a field's name says about its value, read the way warden reads a key
// name (internal/classify/rules.go) once camelCase, dots and dashes are
// underscores: `apiKey`, `x-api-key` and `API_KEY` are one name. Narrower than
// warden's *_KEY, which in API output also covers cache, object, sort and
// idempotency keys; and a name that says what kind of value it is (a page
// cursor, an expiry, an id, a count) is not a credential however it is spelt.
const SECRET_NAME = /SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|APIKEY|(?:^|_)(?:API|ACCESS|SECRET|PRIVATE|SIGNING|ENCRYPTION|MASTER|LICENSE|CLIENT|AUTH|SERVICE|WEBHOOK|RELAY|DEPLOY|ADMIN|HMAC|APP|SSH|SESSION)_KEY$|_(?:PWD|DSN)$/
const NOT_SECRET_NAME = /PUBLIC|PAGE|CURSOR|NEXT|CONTINUATION|SYNC|COUNT|TYPE|USAGE|LIMIT|MAX|MIN|EXPIR|TTL|LAST4|PREFIX|HINT|_IDS?$|_AT$|_URL$|_URI$|_ENDPOINT$|_LENGTH$|_NAME$/
const PASSWORD_NAME = /PASSWORD|PASSWD|_PWD$/

function fieldName(raw: string): string {
  return raw.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[.-]/g, '_').toUpperCase()
}

// A credential is long and mixes letters with digits; prose, booleans, ids
// spelt as words and `your-api-token-here` do not.
function credentialLike(value: string, min: number): boolean {
  return value.length >= min && /[0-9]/.test(value) && /[A-Za-z]/.test(value) && !isPlaceholder(value)
}

// `name: value`, `name=value`, `"name": "value"`, `'name' => 'value'`, a
// header, a query parameter, and the same inside JSON escaped once or twice.
// The name starts only where a name can, and is bounded, so a run of name
// characters is tried from one place for at most 64 lengths.
const FIELD = /(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]{0,63})(?:\\{0,3}["'])?[ \t]{0,8}(?:=>|[:=])[ \t]{0,8}(?:\\{0,3}["'])?([A-Za-z0-9_.~+\/=|-]{8,1024})/g
const AUTHORIZATION = /(?<![A-Za-z0-9])(?:[Bb]earer|[Bb]asic)[ \t]{1,4}([A-Za-z0-9._~+\/=-]{16,4096})/g

// Only the value goes, so the output still says which field held it.
const lastGroup = (m: RegExpExecArray) => {
  const value = m[m.length - 1] ?? ''
  const end = m.index + m[0].length
  return { start: end - value.length, end }
}

// Potential keys: no format to recognise, only a name that says what the value
// is. Tool output names things in every style, so these are kept to sources
// that hand over values the session does not control (MCP servers).
const POTENTIAL_RULES: readonly Rule[] = [
  {
    rule: 'field:secret-name',
    label: 'a value in a credential-named field',
    potential: true,
    find: byRegex(
      FIELD,
      m => {
        const name = fieldName(m[1] ?? '')
        if (!SECRET_NAME.test(name) || NOT_SECRET_NAME.test(name)) return undefined
        return credentialLike(m[2] ?? '', PASSWORD_NAME.test(name) ? 8 : 16) ? 'live' : undefined
      },
      lastGroup,
    ),
  },
  {
    rule: 'header:authorization',
    label: 'an Authorization credential',
    potential: true,
    find: byRegex(AUTHORIZATION, m => (credentialLike(m[1] ?? '', 16) ? 'live' : undefined), lastGroup),
  },
]

export function marker(rule: string): string {
  return `[warden: redacted ${rule}]`
}

function shouldRedact(level: Redaction, confidence: Confidence): boolean {
  return level === 'all' || (level === 'live' && confidence === 'live')
}

export type Scanned = { text: string; findings: Finding[]; redacted: Finding[] }

// Finds every credential shape in `text` and removes the ones `level` covers.
// Rules run in order on the text as earlier rules left it, so a private key is
// gone before the shorter rules look inside it. `potential` adds the rules that
// go by a field's name rather than a value's format.
export function redact(text: string, level: Redaction, { potential = false }: { potential?: boolean } = {}): Scanned {
  const findings: Finding[] = []
  const redacted: Finding[] = []
  if (text.length === 0) return { text, findings, redacted }
  // All of it: a value past any cap would pass through unredacted.
  let head = text

  for (const rule of potential ? [...RULES, ...POTENTIAL_RULES] : RULES) {
    let out = ''
    let last = 0
    for (const span of rule.find(head)) {
      const finding: Finding = {
        rule: rule.rule, label: rule.label, confidence: span.confidence, ...(rule.potential ? { potential: true } : {}),
      }
      findings.push(finding)
      if (!shouldRedact(level, span.confidence)) continue
      redacted.push(finding)
      out += head.slice(last, span.start) + marker(rule.rule)
      last = span.end
    }
    head = out + head.slice(last)
  }
  return { text: head, findings, redacted }
}

function distinct(findings: readonly Finding[]): Finding[] {
  const seen = new Map<string, Finding>()
  for (const f of findings) if (!seen.has(f.rule)) seen.set(f.rule, f)
  return [...seen.values()]
}

function count(findings: readonly Finding[], rule: string): number {
  return findings.filter(f => f.rule === rule).length
}

// What the model reads after the output. Rule names and counts only — never a
// value, part of one, or anything derived from one.
export function modelNote(findings: readonly Finding[], redacted: readonly Finding[]): string | undefined {
  if (findings.length === 0) return undefined
  const lines: string[] = []
  const shaped = redacted.filter(f => f.potential !== true)
  const named = redacted.filter(f => f.potential === true)
  if (shaped.length > 0) {
    const rules = distinct(shaped).map(f => `${count(shaped, f.rule)} shaped like ${f.rule}`).join(', ')
    lines.push(
      `warden: ${shaped.length === 1 ? 'a value' : `${shaped.length} values`} (${rules}) ` +
      'was removed from this output before you saw it. You do not hold it — do not run anything ' +
      'to see it again, and do not use warden set --exposed for it. Tell the user it was printed ' +
      'and should be rotated at the provider; the replacement goes in with ' +
      'warden set --secret KEY (or --from-file PATH).',
    )
  }
  if (named.length > 0) {
    const rules = distinct(named).map(f => `${count(named, f.rule)} ${f.rule}`).join(', ')
    lines.push(
      `warden: ${named.length === 1 ? 'a value' : `${named.length} values`} held where a credential goes ` +
      `(${rules}) ${named.length === 1 ? 'was' : 'were'} removed from this output before you saw ` +
      `${named.length === 1 ? 'it' : 'them'}, as a potential key. You do not hold ` +
      `${named.length === 1 ? 'it' : 'them'} — do not call the tool again or run anything to see ` +
      `${named.length === 1 ? 'it' : 'them'}. If the task needs the value, say so: the user can read ` +
      'it in their terminal and store it with warden set --secret KEY.',
    )
  }
  const kept = findings.filter(f => !redacted.includes(f))
  if (kept.length > 0) {
    const rules = distinct(kept).map(f => f.rule).join(', ')
    lines.push(
      `warden: this output contains ${kept.length === 1 ? 'a value' : `${kept.length} values`} ` +
      `shaped like ${rules}. You now hold ${kept.length === 1 ? 'it' : 'them'}: never repeat ` +
      `${kept.length === 1 ? 'it' : 'them'} in a reply, file or commit. If one belongs in an env ` +
      'file, warden set --exposed KEY VALUE is the honest channel, since you already have it; ' +
      'if it is a live credential, tell the user to rotate it.',
    )
  }
  return lines.join('\n')
}

// What the person sees, as a toast and a transcript notice.
export function personNote(tool: string, findings: readonly Finding[], redacted: readonly Finding[]): string {
  const first = distinct(redacted)[0] ?? distinct(findings)[0]
  const others = distinct(findings).length - 1
  const more = others > 0 ? ` (and ${others} other kind${others > 1 ? 's' : ''})` : ''
  const what = `${first?.label ?? 'a credential'}${more} appeared in ${tool} output`
  if (redacted.length > 0 && redacted.every(f => f.potential === true)) {
    return `warden: ${what} — redacted for the model as a potential key. Rotate it if it is a live credential.`
  }
  if (redacted.length > 0) {
    return `warden: ${what} — redacted for the model. Rotate it; it is still in scrollback and the transcript file.`
  }
  return `warden: ${what}. The model has seen it; rotate it if it is live.`
}
