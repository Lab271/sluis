#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["z3-solver==5.4.1.0"]
# ///
"""Z3 model of the artifact state design (.openspec/state-model.md, #261).

One artifact, one proxy, one server. The model is a transition relation over
the state below, unrolled K steps from the initial state (bounded model
checking). Each invariant is checked as "no run of <= K steps violates it":
the solver answers unsat (proved up to the bound) or sat (a counterexample,
printed as a trace).

Two variants of the proxy are modelled:
  target  the design (allow-list snapshot, destroy on withdrawal, fail closed)
  today   what the code does at v0.68.5, read from downstream.rs, store.rs,
          snapshot.rs, src/cli/records.rs and crates/sluis-core/src/book.rs
          (deny-list snapshot checked before the cache, bytes deleted only on a
          hash mismatch, a stale snapshot still serves the cache, `sluis server
          release` lifts quarantined and recalled artifacts with no approver and
          no re-check; an administrator's block is permanent and leaves only by
          `EXCEPTION`, which needs an approver and re-checks integrity,
          advisories and policy exclusions. State
          `blocked` stands for an administrator's block: a policy-made block is
          not separated here)
and a set of mutations of `target`, each breaking one rule. The run fails
unless every expectation in EXPECT holds: the target proves everything, the
baseline and every mutation is caught. A mutation that is not caught means
the invariant is vacuous.

The names in STATES, CACHE, ACTIONS and INVARIANTS must all appear in
backticks in the doc, and the doc's INV-n must all exist here (--check-doc).

Usage: uv run tools/state_model.py [--doc .openspec/state-model.md] [-v]
"""

import argparse
import re
import sys

from z3 import And, Bool, BoolVal, If, Implies, Int, Not, Or, Solver, sat, unsat

STATES = ["unknown", "quarantined", "released", "recalled", "blocked"]
CACHE = ["absent", "cached"]
ACTIONS = [
    "FETCH_SERVER", "RELEASE_POLICY", "EARLY_RELEASE", "RECALL", "UNRECALL",
    "BLOCK", "EXCEPTION", "RESTORE", "RECEIVE", "TICK", "LOSE_SNAPSHOT",
    "PROXY_FETCH", "PLANT", "ADMIN_RELEASE",
]
INVARIANTS = {
    "INV-1": "a served artifact is released, or left released at most M ticks ago",
    "INV-2": "blocked reaches released only by EXCEPTION, with an approver, integrity, advisories and exclusions checked",
    "INV-3": "nothing is served without knowledge of the server at most M ticks old",
    "INV-4": "every release passes integrity and advisories",
    "INV-6": "learning an artifact isn't released leaves no bytes",
    "INV-7": "no new artifact is taken without knowledge of the server at most N ticks old",
    "SANITY": "some run serves an artifact (the model isn't vacuously safe)",
}
U, Q, R, RC, B = range(5)
A = {name: i for i, name in enumerate(ACTIONS)}
N = 2   # ticks until the proxy stops taking NEW artifacts (ADR-0013: 10 minutes)
M = 4   # ticks until it stops serving CACHED ones too (D1; M > N)
K = 10  # steps; the longest scenario needs 10 (fetch, release, receive,
        # proxy fetch, recall, then M + 1 ticks)
BIG = 1000  # "never withdrawn"


class Model:
    """target by default; `today` and the `mutate` set change one rule each."""

    def __init__(self, today=False, mutate=()):
        self.today, self.mut = today, set(mutate)
        s = Solver()
        self.s = s
        self.v = [self._vars(i) for i in range(K + 1)]
        self.e = [self._event(i) for i in range(K)]
        v0 = self.v[0]
        s.add(v0["S"] == U, v0["C"] == 0, v0["L"] == False, v0["W"] == False,  # noqa: E712
              v0["have"] == False, v0["age"] == 0, v0["wage"] == BIG)  # noqa: E712
        for i in range(K):
            s.add(self._step(self.v[i], self.v[i + 1], self.e[i]))

    @staticmethod
    def _vars(i):
        return dict(S=Int(f"S{i}"), C=Int(f"C{i}"), L=Bool(f"L{i}"), W=Bool(f"W{i}"),
                    have=Bool(f"have{i}"), age=Int(f"age{i}"), wage=Int(f"wage{i}"))

    @staticmethod
    def _event(i):
        return dict(ev=Int(f"ev{i}"), appr=Bool(f"appr{i}"), integ=Bool(f"integ{i}"),
                    adv=Bool(f"adv{i}"), delay=Bool(f"delay{i}"),
                    excl=Bool(f"excl{i}"))  # the exclusion list covers the version

    def served(self, x):
        if self.today:
            # deny-list: refuse only what the snapshot withdrew; stale is fine
            return And(x["C"] == 1, Not(And(x["have"], x["W"])))
        fresh = BoolVal(True) if "no-staleness" in self.mut else And(x["have"], x["age"] <= M)
        listed = Not(x["W"]) if "deny-list" in self.mut else x["L"]
        return And(x["C"] == 1, fresh, listed)

    def _step(self, x, y, e):
        ev, same = e["ev"], lambda *k: And(*[y[n] == x[n] for n in k])
        checks = And(e["integ"], e["adv"])
        early_checks = BoolVal(True) if "early-skips-checks" in self.mut else checks
        approver = BoolVal(True) if "exception-no-approver" in self.mut else e["appr"]
        # EXCEPTION refuses a version the exclusion list still covers (#280)
        exc_ok = checks if "exception-ignores-exclusion" in self.mut else And(checks, Not(e["excl"]))
        destroys = not self.today and "no-destroy" not in self.mut
        new_ok = (BoolVal(True) if self.mut & {"no-staleness", "fetch-ignores-staleness"}
                  else And(x["have"], x["age"] <= N))
        permitted = (And(Not(x["W"]), new_ok) if self.today else And(x["L"], new_ok))
        withdrawn_now = And(x["S"] == R, y["S"] != R)
        wage = If(withdrawn_now, 0, If(ev == A["TICK"], x["wage"] + 1, x["wage"]))
        everything = ["S", "C", "L", "W", "have", "age", "wage"]

        t = not self.today  # EARLY_RELEASE and UNRECALL don't exist today

        def act(name, guard, **change):
            keep = [n for n in everything if n not in change and n != "wage"]
            return And(ev == A[name], guard, same(*keep),
                       *[y[n] == c for n, c in change.items()])

        a = [
            act("FETCH_SERVER", x["S"] == U, S=Q),
            act("RELEASE_POLICY", And(x["S"] == Q, checks, e["delay"]), S=R),
            act("EARLY_RELEASE", And(t, x["S"] == Q, early_checks, e["appr"]), S=R),
            act("RECALL", x["S"] == R, S=RC),
            act("UNRECALL", And(t, x["S"] == RC, checks), S=R),
            act("BLOCK", Or(x["S"] == Q, x["S"] == R, x["S"] == RC), S=B),
            act("EXCEPTION", And(x["S"] == B, approver, exc_ok), S=R),
            # today: an administrator's block is refused, so only Q and RC are lifted
            act("ADMIN_RELEASE", And(self.today, Or(x["S"] == Q, x["S"] == RC)), S=R),
            act("RESTORE", BoolVal(True), S=U),
            act("RECEIVE", BoolVal(True), have=True, age=0, L=(x["S"] == R),
                W=Or(x["S"] == RC, x["S"] == B),
                C=If(destroys, If(x["S"] == R, x["C"], 0), x["C"])),
            act("TICK", BoolVal(True), age=x["age"] + 1),
            act("LOSE_SNAPSHOT", BoolVal(True), have=False),
            act("PROXY_FETCH", And(x["C"] == 0, x["S"] == R, permitted), C=1),
            act("PLANT", x["C"] == 0, C=1),
        ]
        return And(Or(*a), ev >= 0, ev < len(ACTIONS), y["wage"] == wage)

    def violation(self, inv):
        v, e, s = self.v, self.e, []
        for i in range(K):
            x, y, ev = v[i], v[i + 1], e[i]
            if inv == "INV-1":
                s.append(And(self.served(y), y["S"] != R, y["wage"] > M))
            elif inv == "INV-2":
                s.append(And(x["S"] == B, y["S"] == R,
                             Not(And(ev["ev"] == A["EXCEPTION"], ev["appr"], ev["integ"], ev["adv"],
                                     Not(ev["excl"])))))
            elif inv == "INV-3":
                s.append(And(self.served(y), Not(And(y["have"], y["age"] <= M))))
            elif inv == "INV-4":
                s.append(And(x["S"] != R, y["S"] == R, Not(And(ev["integ"], ev["adv"]))))
            elif inv == "INV-7":
                s.append(And(ev["ev"] == A["PROXY_FETCH"], Not(And(x["have"], x["age"] <= N))))
            elif inv == "INV-6":
                s.append(And(ev["ev"] == A["RECEIVE"], Not(y["L"]), y["C"] != 0))
        return Or(*s)

    def check(self, inv):
        self.s.push()
        if inv == "SANITY":
            self.s.add(Or(*[self.served(x) for x in self.v]))
        else:
            self.s.add(self.violation(inv))
        r = self.s.check()
        trace = self._trace() if r == sat else None
        self.s.pop()
        return r, trace

    def _trace(self):
        m, out = self.s.model(), []
        for i in range(K):
            ev = m.eval(self.e[i]["ev"], model_completion=True).as_long()
            x = self.v[i + 1]
            out.append(f"{ACTIONS[ev]:<15} -> server={STATES[m.eval(x['S']).as_long()]:<11} "
                       f"cache={CACHE[m.eval(x['C']).as_long()]:<6} "
                       f"snap={'yes' if m.eval(x['have']) else 'no ':<3} age={m.eval(x['age'])}")
        return out


# variant -> {invariant: expected result}; anything not listed is "unsat"
PROVED = {inv: unsat for inv in INVARIANTS if inv != "SANITY"} | {"SANITY": sat}
EXPECT = {
    "target": PROVED,
    "today": PROVED | {"INV-1": sat, "INV-3": sat, "INV-4": sat, "INV-6": sat},
    "mutation fetch-ignores-staleness": PROVED | {"INV-7": sat},
    "mutation deny-list": PROVED | {"INV-1": sat},
    "mutation no-staleness": PROVED | {"INV-1": sat, "INV-3": sat, "INV-7": sat},
    "mutation no-destroy": PROVED | {"INV-6": sat},
    "mutation early-skips-checks": PROVED | {"INV-4": sat},
    "mutation exception-no-approver": PROVED | {"INV-2": sat},
    "mutation exception-ignores-exclusion": PROVED | {"INV-2": sat},
}


def build(variant):
    if variant == "target":
        return Model()
    if variant == "today":
        return Model(today=True)
    return Model(mutate=[variant.split()[1]])


def check_doc(path):
    text = open(path, encoding="utf-8").read()
    ticked = set(re.findall(r"`([^`]+)`", text))
    problems = [f"{path}: `{n}` is not in the doc"
                for n in STATES + CACHE + ACTIONS + list(INVARIANTS) if n not in ticked]
    problems += [f"{path}: {n} is not an invariant of the model"
                 for n in sorted(set(re.findall(r"INV-\d+", text))) if n not in INVARIANTS]
    return problems


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--doc", default=".openspec/state-model.md")
    p.add_argument("-v", "--verbose", action="store_true", help="print every counterexample")
    args = p.parse_args()
    bad = check_doc(args.doc)
    for variant, expect in EXPECT.items():
        model = build(variant)
        for inv, want in expect.items():
            got, trace = model.check(inv)
            ok = got == want  # z3 results compare by value, not by hash
            word = ("proved" if got == unsat else
                    "reachable" if inv == "SANITY" else "counterexample")
            print(f"{'ok  ' if ok else 'FAIL'} {variant:<31} {inv:<6} {word}")
            if not ok:
                bad.append(f"{variant} {inv}: expected {want}, got {got}")
            if trace and (args.verbose or not ok):
                print("\n".join("       " + t for t in trace))
    for b in bad:
        print(f"state-model: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
