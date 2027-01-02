# PHP VM semantics that matter to EchoGraph

Source: Nikita Popov, "PHP 7 Virtual Machine" (2017, targets
7.2) and Thomas Punt, "Implementing a Range Operator into
PHP" (2017). The opcode list is dated; the semantic model is
not. WordPress plugins now run PHP 8.x, so treat every
version-specific detail as a pinning requirement, not truth.

## Operand types are taint kinds

- CV: a real variable, live for the whole scope, never
  consumed. Taint on a CV dies only on reassignment. Our
  flow-insensitive taint approximates this; a kill-on-reassign
  pass is the correct refinement.
- TMPVAR: single-use temporary, consumed by its instruction.
  SSA-like; taint through a TMP is exact, no aliasing.
- VAR: may hold REFERENCE or INDIRECT. This is the aliasing
  channel: `$b =& $a`, by-ref parameters, array element
  references. Any IR we build (php-bridge) must mark VAR
  results of fetches as may-alias; CV/TMP results must not
  be conflated with them.
- CONST: literal, foldable. UNUSED: immediate or $this
  convention in fetch opcodes.

## Fetch modes are guard semantics

FETCH_DIM / FETCH_OBJ / FETCH_STATIC_PROP come in R, RW, W,
IS, UNSET, FUNC_ARG variants.

- IS is `isset($map[$key])`: no notice, no initialization.
  That is exactly an allowlist check, and Phase 13 treats
  it as one only when it dominates the sink.
- W initializes missing structure: `$a[$k] = $v` creates the
  path. Write-fetch taint creates containers, it does not
  just propagate.
- FUNC_ARG defers R-vs-W to runtime arginfo: passing
  `$arr[$k]` to an unknown function may initialize and may
  write back if the parameter is by-reference. Interprocedural
  taint must assume by-ref writeback for unknown callees, or
  record the assumption. SEND_REF / SEND_VAR_EX /
  SEND_VAR_NO_REF_EX encode the same distinction at call
  sites; named arguments (PHP 8) add another binding mode.
- Delayed write fetch: in `$arr[a()][b()] = c()` all
  side effects run first, fetches happen last, adjacent to
  the consuming instruction, so INDIRECT pointers cannot be
  invalidated. Source order is not execution order for
  nested dimension writes. Any guard/sanitizer ordering
  argument over such expressions needs opcode order, not
  text order. Our regex dominance assumes text order; flag
  nested-dim assignments as ordering-unknown.

## Branches, exceptions, finally

- Smart branches fuse comparison + JMPZ/JMPNZ; a NOP breaks
  the fusion when the comparison result is used as a value.
  Presence of a comparison opcode is not a branch. This is
  the VM-level version of Phase 13's rule: an `in_array`
  whose result does not control the sink protects nothing,
  and the optimizer (opcache 0x20000) deletes it. Analyze
  pre-optimization dumps (0x10000) or AST, but score guards
  by control flow, never by presence.
- Exceptions redirect the opline to HANDLE_EXCEPTION;
  live ranges (TMPVAR, LOOP, SILENCE, ROPE) define cleanup.
  Guard dominance needs exception edges: a check that throws
  (wp_die in AJAX context throws WPDieException) dominates
  only paths that do not catch it. A sink inside a catch
  block is reachable precisely when the guard fails.
- Finally is FAST_CALL/FAST_RET with DISCARD_EXCEPTION: a
  return in finally wins over try return and over a thrown
  exception. `continue` out of finally is a compile error,
  worked around by throw-and-catch delegation. Loop
  terminators (Phase 13) must not be credited inside finally
  blocks without checking this.
- Generators copy call frames on yield and restore on
  resume: taint state persists across suspension, and a
  yield inside a handler splits the request lifecycle.
  Rare in plugins; mark yield-containing handlers unknown
  rather than modeling them as straight-line.

## Calls and frames

INIT/SEND/DO with the call frame pushed before arguments
are evaluated: nested calls interleave, `func_get_args`
reads extra args past the CVs. Dynamic calls
(INIT_FCALL_BY_NAME, SEND_USER for call_user_func) resolve
at runtime; the runtime cache then memoizes the target.
For callback resolution this means: literal name, cached
name, and truly dynamic name are three different confidence
levels, and only the first is static proof.

## The range-operator lesson: pipeline completeness

Adding `|>` touched lexer token, parser precedence and AST
node, compiler emission, VM handler with operand-type
specialization, tokenizer data, and the AST pretty printer
(whose omission segfaulted assert()). For php-bridge:

- Pin the PHP version. New syntax (match, enums, readonly,
  fibers, attributes, named args) is new AST nodes and new
  opcodes, exactly like ZEND_AST_RANGE / ZEND_RANGE.
- Unknown AST node or opcode must classify unknown, never
  safe. A missing pretty-printer case crashed; a missing
  analyzer case silently clears a sink, which is worse.
- Operand-type specialization (CONST|TMP|VAR|CV) explodes
  handler variants; consume the generic semantics, not
  specialized dumps, unless the specialization itself is
  the fact being proven (e.g. CONST name = fixed option).
- Precedence/associativity live in the parser, not the
  text. Regex expression splitting will eventually misgroup
  a ternary or coalesce chain; that is the hard ceiling of
  the current candidates.py approach and the argument for
  the AST bridge.
