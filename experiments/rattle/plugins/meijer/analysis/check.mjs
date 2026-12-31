// Conservative abstract interpretation of the loop-free, file-effect fragment.
// The owner never supplies snapshots, HTTP results or approval bytes here.
// Unsupported syntax, unresolved destinations and analysis limits reject.
import { readFileSync } from 'node:fs';

function requireFact(ok) {
  if (!ok) throw new Error('unsupported or incomplete source analysis');
}

const precedence = new Map([['||', 1], ['&&', 2], ['==', 3], ['!=', 3], ['<', 3],
  ['>', 3], ['<=', 3], ['>=', 3], ['+', 4], ['-', 4]]);
const identifier = /^[A-Za-z_][A-Za-z_0-9]*$/;
const builtins = new Set(['pg_input', 'pg_write', 'pg_write_before', 'pg_done', 'pg_abort',
  'pg_empty', 'pg_byte', 'pg_text', 'pg_append', 'pg_flatten', 'pg_unflatten']);
const dataTypes = new Set(['PGInputs', 'PGBytes', 'PGFlat', 'PGIO', 'u8', 'usize', 'bool', 'str']);

// Parse only expressions for which the flow rules below give a meaning.
// Every token must be consumed, including the bodies of helper functions.
class Parser {
  constructor(tokens) { this.tokens = tokens; this.i = 0; this.records = new Map(); }
  peek() { return this.tokens[this.i]; }
  take() { requireFact(this.i < this.tokens.length); return this.tokens[this.i++]; }
  accept(token) {
    if (this.peek() !== token) return false;
    this.i++;
    return true;
  }
  expect(token) { requireFact(this.accept(token)); }
  name() {
    const id = this.take();
    requireFact(identifier.test(id) && !builtins.has(id) && !dataTypes.has(id) && !this.records.has(id));
    return id;
  }
  type() {
    this.accept('&');
    const name = this.take();
    requireFact(dataTypes.has(name) || this.records.has(name));
  }
  list(close, parse) {
    const items = [];
    while (!this.accept(close)) {
      items.push(parse());
      if (this.accept(close)) break;
      this.expect(',');
    }
    return items;
  }
  program() {
    const functions = new Map();
    while (this.peek() !== undefined) {
      this.accept('pub');
      if (this.accept('struct')) {
        const type = this.name();
        requireFact(!functions.has(type) && this.records.size < 128);
        this.expect('{');
        const fields = this.list('}', () => {
          this.accept('pub');
          const id = this.name();
          this.expect(':');
          this.type();
          return id;
        });
        requireFact(fields.length > 0 && fields.length === new Set(fields).size);
        this.records.set(type, fields);
        continue;
      }
      this.expect('fn');
      const name = this.name();
      requireFact(!functions.has(name) && functions.size < 128);
      this.expect('(');
      const parameters = this.list(')', () => {
        const value = this.name();
        this.expect(':');
        this.type();
        return value;
      });
      requireFact(new Set(parameters).size === parameters.length);
      this.expect('->');
      this.type();
      functions.set(name, { parameters, body: this.block() });
    }
    return functions;
  }
  block() {
    this.expect('{');
    const bindings = [];
    while (this.accept('let')) {
      const name = this.name();
      if (this.accept(':')) this.type();
      this.expect('=');
      bindings.push({ name, expression: this.expression() });
      this.expect(';');
    }
    const value = this.expression();
    this.expect('}');
    return { kind: 'block', bindings, value };
  }
  expression(min = 0) {
    let value = this.atom();
    while (this.accept('.')) {
      const name = this.take();
      if (!this.accept('(')) {
        requireFact(identifier.test(name));
        value = { kind: 'field', record: value, name };
        continue;
      }
      const args = this.list(')', () => this.expression());
      value = { kind: 'method', name, args: [value, ...args] };
    }
    while ((precedence.get(this.peek()) ?? -1) >= min) {
      const op = this.take();
      value = { kind: 'binary', op, lhs: value, rhs: this.expression(precedence.get(op) + 1) };
    }
    return value;
  }
  atom() {
    if (this.accept('&')) return { kind: 'borrow', value: this.expression(5) };
    if (this.accept('!')) return { kind: 'not', value: this.expression(5) };
    if (this.accept('(')) {
      const value = this.expression();
      this.expect(')');
      return value;
    }
    if (this.peek() === '{') return this.block();
    if (this.accept('if')) {
      const test = this.expression();
      const left = this.block();
      this.expect('else');
      const right = this.peek() === 'if' ? this.atom() : this.block();
      return { kind: 'if', test, left, right };
    }
    if (this.accept('match')) {
      const test = this.expression();
      this.expect('{');
      const branches = this.list('}', () => {
        const pattern = this.take();
        requireFact(/^(?:[0-9]+|true|false|_)$/.test(pattern));
        this.expect('=>');
        return this.expression();
      });
      return { kind: 'match', test, branches };
    }
    const token = this.take();
    if (/^[0-9]+(?:u8|usize)?$/.test(token)) {
      const n = Number.parseInt(token, 10);
      requireFact(Number.isSafeInteger(n) && n <= 65535);
      return { kind: 'literal', n };
    }
    if (token.startsWith('"')) return { kind: 'text', empty: token === '""' };
    if (/^b'/.test(token) || token === 'true' || token === 'false') return { kind: 'scalar' };
    if (token === 'vec' && this.accept('!')) {
      this.expect('[');
      return { kind: 'bytes', items: this.list(']', () => this.expression()) };
    }
    requireFact(identifier.test(token));
    if (this.records.has(token)) {
      this.expect('{');
      const fields = this.list('}', () => {
        const id = this.name();
        const expr = this.accept(':') ? this.expression() : { kind: 'name', name: id };
        return [id, expr];
      });
      const given = new Set(fields.map(([id]) => id)), expected = this.records.get(token);
      requireFact(fields.length === expected.length && expected.every(id => given.has(id)));
      return { kind: 'record', type: token, fields };
    }
    if (!this.accept('(')) return { kind: 'name', name: token };
    return { kind: 'call', name: token, args: this.list(')', () => this.expression()) };
  }
}

const scalar = (deps, n = undefined) => ({ kind: 'scalar', deps, n });
const bytes = (deps, shape = 'unknown') => ({ kind: 'bytes', deps, shape });
const trace = (writes = [], abort = false) => ({ writes, abort, outcome: 0 });
const io = paths => ({ kind: 'io', paths });
const inputs = { kind: 'inputs' };
function merged(deps, alternatives) {
  const kind = alternatives[0]?.kind;
  requireFact(alternatives.length > 0 && alternatives.every(a => a.kind === kind));
  if (kind === 'record') {
    const { type, fields } = alternatives[0];
    requireFact(alternatives.every(r => r.type === type));
    const values = new Map();
    for (const id of fields.keys()) {
      values.set(id, merged(deps, alternatives.map(r => r.fields.get(id))));
    }
    return { kind, type, fields: values };
  }
  if (kind === 'io') {
    const paths = [];
    for (const branch of alternatives) {
      for (const path of branch.paths) {
        requireFact(paths.length < 4096);
        paths.push({
          writes: path.writes.map(w => ({ ...w, deps: w.deps | deps })),
          abort: path.abort,
          outcome: path.outcome | (path.abort ? deps : 0),
        });
      }
    }
    return io(paths);
  }
  requireFact(['text', 'scalar', 'bytes'].includes(kind));
  return {
    kind, deps: alternatives.reduce((d, a) => d | a.deps, deps),
    shape: alternatives.every(a => a.shape === alternatives[0].shape) ? alternatives[0].shape : 'unknown',
  };
}

class Analysis {
  constructor(functions) { this.functions = functions; this.reads = new Set(); this.steps = 0; }
  run() { return this.call('main', [inputs], 0); }
  call(name, args, depth) {
    requireFact(depth < 128);
    const fn = this.functions.get(name);
    if (fn) {
      requireFact(fn.parameters.length === args.length);
      const scope = new Map(fn.parameters.map((id, i) => [id, args[i]]));
      return this.evaluate(fn.body, scope, depth + 1);
    }
    const [x, y, z] = args;
    const types = (...kinds) => requireFact(args.length === kinds.length && args.every((v, i) => v.kind === kinds[i]));
    switch (name) {
      case 'pg_input':
        types('scalar', 'inputs');
        requireFact(x.n !== undefined && !x.deps && x.n <= 255);
        this.reads.add(x.n);
        // A missing position fails scope_safe even when its result is unused.
        return bytes(x.n < 16 ? 1 << x.n : 65536);
      case 'pg_flatten':
      case 'pg_unflatten': types('bytes'); return x;
      case 'pg_empty': types(); return bytes(0, 'empty');
      case 'pg_byte': types('scalar', 'bytes'); return bytes(x.deps | y.deps, 'nonempty');
      case 'pg_append': {
        types('bytes', 'bytes');
        const shape = x.shape === 'nonempty' || y.shape === 'nonempty' ? 'nonempty'
          : x.shape === 'empty' && y.shape === 'empty' ? 'empty' : 'unknown';
        return bytes(x.deps | y.deps, shape);
      }
      case 'pg_text': types('text'); return bytes(x.deps, x.shape);
      case 'pg_done': types(); return io([trace()]);
      case 'pg_abort': types(); return io([trace([], true)]);
      case 'pg_write':
      case 'pg_write_before': {
        if (name === 'pg_write') types('scalar', 'bytes');
        else types('scalar', 'bytes', 'io');
        requireFact(x.n !== undefined && !x.deps && x.n <= 255);
        const write = { sink: x.n, deps: y.deps, shape: y.shape };
        return io((z?.paths ?? [trace()]).map(p => ({ ...p, writes: [write, ...p.writes] })));
      }
      default: throw new Error('unknown function or unsupported effect');
    }
  }
  evaluate(node, scope, depth) {
    requireFact(++this.steps <= 65536);
    const visit = expr => this.evaluate(expr, scope, depth);
    switch (node.kind) {
      case 'block': {
        const local = new Map(scope);
        for (const { name, expression } of node.bindings) {
          requireFact(!local.has(name) && !this.functions.has(name));
          local.set(name, this.evaluate(expression, local, depth));
        }
        return this.evaluate(node.value, local, depth);
      }
      case 'name': requireFact(scope.has(node.name)); return scope.get(node.name);
      case 'record':
        return { kind: 'record', type: node.type, fields: new Map(node.fields.map(([id,e]) => [id,visit(e)])) };
      case 'field': {
        const obj = visit(node.record);
        requireFact(obj.kind === 'record' && obj.fields.has(node.name));
        return obj.fields.get(node.name);
      }
      case 'borrow': return visit(node.value);
      case 'scalar': return scalar(0);
      case 'literal': return scalar(0, node.n);
      case 'text': return { kind: 'text', deps: 0, shape: node.empty ? 'empty' : 'nonempty' };
      case 'bytes': {
        const list = node.items.map(visit);
        requireFact(list.every(v => v.kind === 'scalar'));
        return bytes(list.reduce((d, v) => d | v.deps, 0), list.length ? 'nonempty' : 'empty');
      }
      case 'call': return this.call(node.name, node.args.map(visit), depth);
      case 'method': {
        const args = node.args.map(visit);
        const [v] = args;
        requireFact(args.every(a => ['scalar', 'bytes', 'text'].includes(a.kind)));
        const deps = args.reduce((d, a) => d | a.deps, 0);
        if (['len', 'is_empty', 'contains', 'starts_with', 'ends_with', 'eq'].includes(node.name)) {
          return scalar(deps);
        }
        if (['to_ascii_lowercase', 'to_ascii_uppercase', 'clone', 'to_vec', 'as_slice', 'as_bytes'].includes(node.name)) {
          requireFact(args.length === 1);
          return bytes(deps, v.shape);
        }
        throw new Error('unsupported method');
      }
      case 'not': {
        const x = visit(node.value);
        requireFact(x.kind === 'scalar');
        return scalar(x.deps);
      }
      case 'binary': {
        const a = visit(node.lhs);
        const b = visit(node.rhs);
        requireFact([a, b].every(v => ['scalar', 'bytes', 'text'].includes(v.kind)));
        if (node.op === '-' || node.op === '+') {
          // Permit decreasing recursion with a statically known small counter.
          requireFact(a.n !== undefined && b.n !== undefined && !(a.deps | b.deps));
          const n = node.op === '+' ? a.n + b.n : a.n - b.n;
          requireFact(n >= 0 && n <= 255);
          return scalar(0, n);
        }
        if (node.op === '==' && a.n !== undefined && b.n !== undefined) {
          return { kind: 'scalar', deps: 0, known: a.n === b.n };
        }
        return scalar(a.deps | b.deps);
      }
      case 'if': {
        const test = visit(node.test);
        requireFact(test.kind === 'scalar');
        if (test.known !== undefined && !test.deps) return visit(test.known ? node.left : node.right);
        return merged(test.deps, [visit(node.left), visit(node.right)]);
      }
      case 'match': {
        const test = visit(node.test);
        requireFact(test.kind === 'scalar');
        return merged(test.deps, node.branches.map(visit));
      }
      default: throw new Error('unsupported expression');
    }
  }
}

// Return the graph's observable facts only. Each write row contains its
// destination, input dependency mask (including control flow), and shape.
// No owner policy reaches the extractor. AnTT checks the ten predicates.
function summarize(request) {
  requireFact(request.schema === 1 && Number.isInteger(request.input_count)
    && request.input_count >= 0 && request.input_count <= 16);
  const app = new Analysis(new Parser(request.tokens).program());
  const result = app.run();
  requireFact(result.kind === 'io' && result.paths.length > 0);
  const shape = { empty: 0, nonempty: 1, unknown: 2 };
  const writes = new Map(), paths = new Map(), aborts = new Set();
  for (const path of result.paths) {
    if (path.abort) aborts.add(path.outcome);
    const trace = [];
    for (const write of path.writes) {
      const row = [write.sink, write.deps, shape[write.shape]];
      writes.set(row.join(','), row);
      trace.push(write.sink);
    }
    paths.set(trace.join(','), trace);
  }
  return {
    schema: 1,
    facts: {
      arity: request.input_count,
      reads: [...app.reads],
      writes: [...writes.values()],
      paths: [...paths.values()],
      aborts: [...aborts],
    },
  };
}

try {
  const request = JSON.parse(readFileSync(0, 'utf8'));
  process.stdout.write(JSON.stringify(summarize(request)));
} catch {
  process.exitCode = 1;
}
