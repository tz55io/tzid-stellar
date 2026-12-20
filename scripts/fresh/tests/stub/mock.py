"""Offline mock of the Stellar CLI, the RPC (via curl), sleep, cargo, rustc and the claim
signer, for scripts/fresh/tests/run.sh. Never opens a network connection and never
touches a real keystore.

It models the POLICY of the C1-C9 and P1-P3 stacks (claims, trusted issuers, scopes,
expiry, revocation, per-wallet freeze, roles, authorization, balances) so that the case
scripts' expected outcomes are checked against independently computed results, not
against canned successes. Faults can be injected to exercise every outcome class.

State lives in $HOME/stub/: state.json (world), control.json (test knobs), log (calls),
violations (policy violations), env.log (environment keys seen by each child process).
JSON shapes of fetched results/meta/events follow the stellar-xdr JSON names verified
offline with `stellar xdr encode/decode` (CLI 28.1.0).
"""
import base64
import hashlib
import json
import os
import sys
import time

HOME = os.environ.get("HOME", "/nonexistent")
D = os.path.join(HOME, "stub")
# The claim signer runs with an empty environment (no HOME): its stub dir comes from argv.
if len(sys.argv) > 1 and sys.argv[1].startswith("signer:"):
    D = sys.argv[1].split(":", 1)[1]
TESTNET = "Test SDF Network ; September 2015"
PUBNET = "Public Global Stellar Network ; September 2015"


# ---------------------------------------------------------------- utilities
def p(path):
    return os.path.join(D, path)


def load(name, default):
    try:
        with open(p(name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def save(name, obj):
    tmp = p(name + ".tmp")
    with open(tmp, "w") as f:
        json.dump(obj, f, sort_keys=True)
    os.replace(tmp, p(name))


def append(name, line):
    with open(p(name), "a") as f:
        f.write(line + "\n")


def violation(msg):
    append("violations", msg + " :: " + " ".join(sys.argv[2:]))


CTL = load("control.json", {})


def crc16(d):
    c = 0
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def strkey(version, payload):
    raw = bytes([version]) + payload
    return base64.b32encode(raw + crc16(raw).to_bytes(2, "little")).decode()


def strkey_decode(s):
    return base64.b32decode(s)[1:33]


def seed_bytes(alias):
    return hashlib.sha256(b"seed:" + alias.encode()).digest()


def pub_bytes_from_seed(seed):
    return hashlib.sha256(b"pub:" + seed).digest()


def alias_addr(alias):
    return strkey(6 << 3, pub_bytes_from_seed(seed_bytes(alias)))


def alias_seed(alias):
    return strkey(18 << 3, seed_bytes(alias))


def new_contract_id(tag):
    return strkey(2 << 3, hashlib.sha256(("contract:" + tag).encode()).digest())


def is_secretish(a):
    import re
    return bool(re.search(r"S[A-Z2-7]{55}", a))


class ContractError(Exception):
    def __init__(self, code):
        self.code = code


class AuthError(Exception):
    def __init__(self, address):
        self.address = address


# ---------------------------------------------------------------- world state
def world():
    return load("state.json", {"now_offset": 0, "uploads": {}, "contracts": {}, "ledger": {}, "seq": 1000, "n_deploy": 0})


# RR-05: a fixed fixture time base (deliberately far from wall-clock time). Mocked `date`,
# the ledger's credential evaluation and the claim signer all read this clock; it advances
# only through mocked `sleep` (simulated waiting).
CLOCK_BASE = int(CTL.get("clock_base", 1_900_000_000))


def vnow():
    return CLOCK_BASE + int(world().get("now_offset", 0))


def now(w):
    return CLOCK_BASE + int(w.get("now_offset", 0))


def resolve(v):
    """CLI address argument: alias name, G-address or contract ID."""
    if len(v) == 56 and v[0] in "GC":
        return v
    return alias_addr(v)


def kv(args):
    """--key value pairs after the function name."""
    out = {}
    i = 0
    while i < len(args):
        k = args[i]
        if k.startswith("--") and i + 1 < len(args):
            out[k[2:]] = args[i + 1]
            i += 2
        else:
            i += 1
    return out


KINDS = {
    "tzid.wasm": "tzid",
    "oz-rwa-compliance.wasm": "compliance",
    "tzid-rwa-verifier.wasm": "adapter",
    "oz-rwa-token.wasm": "token",
    "rwa-probe-guarded.wasm": "probe",
    "rwa-probe.wasm": "probe-historical",
    "rwa_claim_topics_and_issuers_example.wasm": "cti",
    "oz_claim_issuer_revocable.wasm": "issuer",
    "rwa_identity_example.wasm": "identity",
    "rwa_identity_registry_example.wasm": "irs",
    "rwa_identity_verifier_example.wasm": "ver",
}


def construct(kind, a):
    if kind == "adapter":
        cfg = json.loads(a["config"])
        return {"admin": cfg["admin"], "tzid": cfg["tzid"], "trusted": cfg["trusted_issuers"], "scope": cfg["scope"]}
    if kind == "token":
        return {"admin": resolve(a["admin"]), "roles": {"manager": [resolve(a["manager"])]}, "compliance": a["compliance"],
                "verifier": a["identity_verifier"], "balances": {}, "frozen": {}}
    if kind == "probe":
        return {"controller": resolve(a["controller"]), "token": a["token"]}
    if kind in ("compliance", "cti", "irs"):
        return {"admin": resolve(a.get("admin", a.get("owner", "x"))), "manager": resolve(a["manager"]) if "manager" in a else None,
                "tokens": [], "topics": [], "issuers": {}, "ids": {}}
    if kind == "issuer":
        return {"owner": resolve(a["owner"]), "keys": [], "revoked": []}
    if kind == "identity":
        return {"owner": resolve(a["owner"]), "claims": []}
    if kind == "ver":
        return {"irs": a["identity_registry_storage"], "cti": a["claim_topics_and_issuers"]}
    return {}


# ---------------------------------------------------------------- policy
def eligible(w, token, who):
    ver = w["contracts"].get(token["verifier"])
    if ver is None:
        return False
    t = now(w)
    if ver["kind"] == "adapter":
        tz = w["contracts"][ver["s"]["tzid"]]["s"]
        for c in tz.get("claims", []):
            if (c["wallet"] == who and c["issuer"] in ver["s"]["trusted"] and c["scope"] == ver["s"]["scope"]
                    and not c["revoked"] and c["expiry"] > t):
                return True
        return False
    if ver["kind"] == "ver":
        irs = w["contracts"][ver["s"]["irs"]]["s"]
        ident = irs["ids"].get(who)
        if ident is None:
            return False
        cti = w["contracts"][ver["s"]["cti"]]["s"]
        for c in w["contracts"][ident]["s"]["claims"]:
            iss = w["contracts"].get(c["issuer"])
            if c["topic"] != 1 or c["issuer"] not in cti["issuers"] or iss is None:
                continue
            if c["signature"][:64] not in iss["s"]["keys"]:
                continue
            if [ident, 1, c["data"]] in iss["s"]["revoked"]:
                continue
            valid_until = int(c["data"][16:32], 16)
            if valid_until > t:
                return True
        return False
    return False


def need(auth, addr):
    auth.append(addr)


def has_role(tok, who, role="manager"):
    return who in tok["roles"].get(role, [])


def token_mint(w, tok, to, amount, operator):
    if not has_role(tok, operator):
        raise ContractError(2000)
    if tok["frozen"].get(to):
        raise ContractError(302)
    if not eligible(w, tok, to):
        raise ContractError(304)
    tok["balances"][to] = tok["balances"].get(to, 0) + amount


def call(w, cid, fn, a, auth):
    """Execute a contract call on world w (mutated). Returns a JSON ScVal-like value."""
    c = w["contracts"].get(cid)
    if c is None:
        raise ContractError(9999)
    k, s = c["kind"], c["s"]
    if k == "token":
        if fn == "mint":
            op = resolve(a["operator"]); need(auth, op)
            token_mint(w, s, resolve(a["to"]), int(a["amount"]), op)
            return "void"
        if fn == "transfer":
            frm, to, amt = resolve(a["from"]), resolve(a["to"]), int(a["amount"])
            need(auth, frm)
            if s["frozen"].get(frm) or s["frozen"].get(to):
                raise ContractError(302)
            if not eligible(w, s, frm) or not eligible(w, s, to):
                raise ContractError(304)
            if s["balances"].get(frm, 0) < amt:
                raise ContractError(100)
            s["balances"][frm] -= amt
            s["balances"][to] = s["balances"].get(to, 0) + amt
            return "void"
        if fn == "set_address_frozen":
            op = resolve(a["operator"]); need(auth, op)
            if not has_role(s, op):
                raise ContractError(2000)
            s["frozen"][resolve(a["user_address"])] = a["freeze"] == "true"
            return "void"
        if fn in ("grant_role", "revoke_role"):
            caller = resolve(a["caller"]); need(auth, caller)
            if caller != s["admin"]:
                raise ContractError(2000)
            lst = s["roles"].setdefault(a["role"], [])
            acct = resolve(a["account"])
            if fn == "grant_role" and acct not in lst:
                lst.append(acct)
            if fn == "revoke_role":
                if acct not in lst:
                    raise ContractError(2001)
                lst.remove(acct)
            return "void"
        if fn == "has_role":
            lst = s["roles"].get(a["role"], [])
            acct = resolve(a["account"])
            return {"u32": lst.index(acct)} if acct in lst else "void"
        if fn == "balance":
            return {"i128": str(s["balances"].get(resolve(a["account"]), 0))}
        if fn == "is_frozen":
            return {"bool": bool(s["frozen"].get(resolve(a["user_address"])))}
        if fn == "total_supply":
            return {"i128": str(sum(s["balances"].values()))}
    if k == "probe":
        if fn == "attempt_mint":
            need(auth, s["controller"])
            tok = w["contracts"][s["token"]]["s"]
            snapshot = json.dumps(tok)
            try:
                token_mint(w, tok, resolve(a["to"]), int(a["amount"]), cid)
                code = 0
            except ContractError as e:
                w["contracts"][s["token"]]["s"] = json.loads(snapshot)
                code = e.code
            return {"u32": code}
    if k == "tzid":
        iss = resolve(a["issuer"]); need(auth, iss)
        claims = s.setdefault("claims", [])
        wal, scope = resolve(a["wallet"]), a["scope"]
        claims[:] = [x for x in claims if not (x["issuer"] == iss and x["wallet"] == wal and x["scope"] == scope)] if fn == "issue" else claims
        if fn == "issue":
            claims.append({"issuer": iss, "wallet": wal, "scope": scope, "expiry": int(a["expiry"]), "revoked": False})
            return "void"
        if fn == "revoke":
            for x in claims:
                if x["issuer"] == iss and x["wallet"] == wal and x["scope"] == scope:
                    x["revoked"] = True
            return "void"
    if k == "adapter" and fn == "set_trusted_issuers":
        need(auth, s["admin"])
        s["trusted"] = json.loads(a["trusted_issuers"])
        return "void"
    if k in ("compliance", "irs") and fn == "bind_token":
        need(auth, resolve(a["operator"]))
        s["tokens"].append(a["token"])
        return "void"
    if k == "cti":
        need(auth, resolve(a["operator"]))
        if fn == "add_claim_topic":
            s["topics"].append(int(a["claim_topic"]))
        elif fn == "add_trusted_issuer":
            s["issuers"][a["trusted_issuer"]] = json.loads(a["claim_topics"])
        return "void"
    if k == "issuer":
        need(auth, s["owner"])
        if fn == "allow_key":
            s["keys"].append(a["public_key"])
        elif fn == "set_claim_revoked":
            entry = [a["identity"], int(a["claim_topic"]), a["claim_data"]]
            if a["revoked"] == "true" and entry not in s["revoked"]:
                s["revoked"].append(entry)
            if a["revoked"] == "false" and entry in s["revoked"]:
                s["revoked"].remove(entry)
        return "void"
    if k == "identity" and fn == "add_claim":
        need(auth, s["owner"])
        iss = w["contracts"].get(a["issuer"])
        if iss is None or a["signature"][:64] not in iss["s"]["keys"]:
            raise ContractError(354)
        s["claims"].append({"topic": int(a["topic"]), "issuer": a["issuer"], "signature": a["signature"], "data": a["data"]})
        return "void"
    if k == "irs" and fn == "add_identity":
        need(auth, resolve(a["operator"]))
        s["ids"][resolve(a["account"])] = a["identity"]
        return "void"
    raise ContractError(9998)


def b64(type_, obj):
    return base64.b64encode(("MOCKXDR|%s|%s" % (type_, json.dumps(obj, separators=(",", ":")))).encode()).decode()


def diag(contract, topic_err, data):
    # DiagnosticEvent JSON shape verified offline with `stellar xdr encode/decode`.
    return {"in_successful_contract_call": False, "event": {"ext": "v0", "contract_id": contract, "type": "diagnostic",
            "body": {"v0": {"topics": [{"symbol": "error"}, {"error": topic_err}], "data": data}}}}


def auth_events(contract, address, subtype="invalid_action"):
    # The host reports a failed require_auth as Auth/InvalidAction (evidence/14-oz-tzid-cases.log).
    return [diag(contract, {"auth": subtype},
                 {"vec": [{"string": "failed account authentication with error"}, {"address": address},
                          {"error": {"value": "unexpected_type"}}]}),
            diag(contract, {"auth": subtype},
                 {"string": "escalating error to VM trap from failed host function call: require_auth"})]


def apply_tx(w, env_obj, text):
    """Executes a signed, simulated envelope against world w; returns the ledger record."""
    if not env_obj.get("simulated") or not env_obj.get("signer"):
        violation("unsimulated or unsigned envelope sent")
    auth = []
    after = json.loads(json.dumps(w))
    status, result, ret, events = "SUCCESS", "tx_success", None, []
    try:
        ret = call(after, env_obj["id"], env_obj["fn"], env_obj["args"], auth)
        signer_addr = alias_addr(env_obj["signer"])
        for a in auth:
            if a != signer_addr:
                raise AuthError(a)
    except AuthError as e:
        status, result, ret = "FAILED", "trapped", None
        # CR-03 faults: the target reports a different Auth subtype, or InvalidAction plus another subtype.
        events = auth_events(env_obj["id"], e.address, "internal_error" if fault("auth_internal", text) else "invalid_action")
        if fault("auth_mixed", text):
            events = events + [diag(env_obj["id"], {"auth": "internal_error"}, {"string": "host internal error"})]
    except ContractError as e:
        status, result, ret = "FAILED", "trapped", None
        events = [diag(env_obj["id"], {"contract": e.code}, {"string": "contract error"})]
    if fault("force_success", text):
        status, result, events = "SUCCESS", "tx_success", []
        ret = ret or "void"
        after = w
    if fault("wrong_code", text) and isinstance(ret, dict) and "u32" in ret:
        ret = {"u32": 999}
    other = new_contract_id("unrelated")
    if fault("noise_extra", text):  # unrelated errors from ANOTHER contract, genuine event kept
        events = [diag(other, {"contract": 7}, {"string": "unrelated"})] + auth_events(other, alias_addr("someone-else")) + events
    if fault("noise_only", text):   # target contract reports an auth failure for a DIFFERENT address
        events = auth_events(env_obj["id"], alias_addr("someone-else"))
    if status == "SUCCESS":
        w.update(after)
    w["seq"] += 1
    return {"status": status, "result": result, "ret": ret, "events": events, "ledger": w["seq"],
            "envelope": env_obj, "no_meta": bool(fault("confirm_missing", text)),
            "no_diag": bool(fault("no_diag", text)), "hash_mismatch": bool(fault("hash_mismatch", text)),
            "wrong_target": bool(fault("wrong_target", text)),
            "visible_after": int((fault("late", text) or {}).get("polls", 0)), "polls": 0}


def xdr_decode(argv):
    o = kv(argv[2:])
    t = o.get("type")
    if o.get("input") != "single-base64" or o.get("output") != "json":
        violation("xdr decode without --input single-base64 --output json")
    try:
        data = base64.b64decode(argv[-1]).decode()
        if not data.startswith("MOCKXDR|"):
            json.loads(data)
    except Exception:
        sys.stderr.write("error: error decoding XDR: failed to fill whole buffer\n")
        return 1
    if data.startswith("MOCKXDR|"):
        _, typ, js = data.split("|", 2)
        if typ != t:
            sys.stderr.write("error: xdr type mismatch\n")
            return 1
        print(js)
        return 0
    env_obj = json.loads(data)  # a signed envelope blob
    if t != "TransactionEnvelope":
        sys.stderr.write("error: not a %s\n" % t)
        return 1
    # TransactionEnvelope JSON shape verified offline with `stellar xdr encode/decode`.
    print(json.dumps({"tx": {"tx": {"source_account": alias_addr(env_obj["source"]), "fee": 100, "seq_num": str(env_obj["nonce"]),
          "cond": "none", "memo": "none", "operations": [{"source_account": None, "body": {"invoke_host_function": {
              "host_function": {"invoke_contract": {"contract_address": env_obj["id"], "function_name": env_obj["fn"], "args": []}},
              "auth": []}}}], "ext": "v0"}, "signatures": []}}, separators=(",", ":")))
    return 0


def cli_value(v):
    """How `stellar contract invoke` prints a return value."""
    if v == "void":
        return "null"
    (t, x), = v.items()
    if t == "i128":
        return '"%s"' % x
    if t == "bool":
        return "true" if x else "false"
    return str(x)


# ---------------------------------------------------------------- faults
def fault(stage, text):
    for f in CTL.get("faults", []):
        if f["stage"] == stage and f["match"] in text and f.get("times", 1) > 0:
            f["times"] = f.get("times", 1) - 1
            save("control.json", CTL)
            return f
    return None


def block():
    """Signals the harness that a step is in flight, then waits until released (max 60 s)."""
    open(p("blocked"), "w").close()
    for _ in range(600):
        if os.path.exists(p("release")):
            return
        time.sleep(0.1)


def maybe_tamper(text):
    f = fault("tamper_signer", text)
    if f:
        w = world()
        path = w.get("signer_path")
        if path and os.path.exists(path):
            with open(path, "a") as fh:
                fh.write("# tampered\n")


# ---------------------------------------------------------------- personalities
def stellar(argv):
    args = " " + " ".join(argv) + " "
    if argv[:1] == ["--version"]:
        print("stellar %s (stub)" % CTL.get("stellar_version", "28.1.0"))
        print("stellar-xdr 28.0.0 (stub)")
        return 0
    if is_secretish(args):
        violation("secret seed in argv")
    for bad in (" --secret", " --seed", " --phrase", " --as-secret", " --overwrite"):
        if bad in args:
            violation("forbidden flag in argv" + bad)
    if argv[:1] == ["keys"]:
        sub = argv[1] if len(argv) > 1 else ""
        alias = argv[2] if len(argv) > 2 else ""
        keystore = CTL.get("keystore")
        if sub in ("address", "public-key"):
            if alias.startswith("missing") or (keystore is not None and alias not in keystore):
                sys.stderr.write("error: no identity\n")
                return 1
            print(alias_addr(alias))
            return 0
        if sub == "secret":
            if alias != CTL.get("secret_alias", "none"):
                violation("keys secret for unexpected alias " + alias)
            print(alias_seed(alias))
            return 0
        if sub == "ls":
            if CTL.get("keys_ls_fail"):
                sys.stderr.write("error: keystore unreadable\n")
                return 1
            for a in (keystore if keystore is not None else []):
                print(a)
            return 0
        if sub in ("generate", "fund"):
            if " --rpc-url " not in args or " --network-passphrase " + TESTNET not in args:
                violation("keys %s without explicit Testnet flags" % sub)
            if CTL.get("forbid_keygen", True):
                violation("key creation/funding invoked: " + args.strip())
            append("keygen", sub + " " + alias)
            return 0
        violation("unexpected keys command")
        return 1

    if argv[:2] == ["xdr", "decode"]:
        return xdr_decode(argv)

    # Every network command must carry the explicit Testnet flags.
    if " --rpc-url " not in args:
        violation("missing --rpc-url")
    if (" --network-passphrase " + TESTNET + " ") not in args and not args.rstrip().endswith("--network-passphrase " + TESTNET):
        violation("missing/incorrect --network-passphrase")
    if " --network " in args:
        violation("implicit --network alias used")
    pre = argv[:argv.index("--")] if "--" in argv else argv
    post = argv[argv.index("--") + 1:] if "--" in argv else []
    opts = kv(pre[2:])
    w = world()
    cmd = " ".join(argv[:2])

    def record_tx(env_obj, status, result, ret=None, events=None):
        h = hashlib.sha256(json.dumps(env_obj, sort_keys=True).encode()).hexdigest()
        w["seq"] += 1
        w["ledger"][h] = {"status": status, "result": result, "ret": ret, "events": events or [], "ledger": w["seq"]}
        return h

    if cmd == "contract upload":
        path = opts["wasm"]
        with open(path, "rb") as f:
            hsh = hashlib.sha256(f.read()).hexdigest()
        w["uploads"][hsh] = os.path.basename(path)
        h = record_tx({"upload": hsh, "n": w["seq"]}, "SUCCESS", "tx_success")
        save("state.json", w)
        sys.stderr.write("ℹ️  Signing transaction: %s\n" % h)
        print(hsh)
        return 0
    if cmd == "contract deploy":
        w["n_deploy"] += 1
        if CTL.get("fail_deploy_n") == w["n_deploy"]:
            save("state.json", w)
            sys.stderr.write("error: transaction simulation failed: stub deploy failure\n")
            return 1
        hsh = opts["wasm-hash"]
        kind = KINDS.get(w["uploads"].get(hsh, ""), "unknown")
        cid = CTL.get("deploy_id") or new_contract_id("%s:%d" % (hsh, w["n_deploy"]))
        w["contracts"][cid] = {"kind": kind, "s": construct(kind, kv(post))}
        h = record_tx({"deploy": cid}, "SUCCESS", "tx_success")
        save("state.json", w)
        sys.stderr.write("ℹ️  Signing transaction: %s\n" % h)
        print(cid)
        return 0
    if cmd == "contract invoke":
        cid, src = opts["id"], opts.get("source")
        fn, fa = post[0], kv(post[1:])
        text = " ".join(post)
        maybe_tamper(text)
        if " --build-only " in args:
            if fault("block", text):
                block()
            if fault("build", text):
                sys.stderr.write("error: stub build failure\n")
                return 1
            env_obj = {"source": src, "id": cid, "fn": fn, "args": fa, "text": text, "nonce": w["seq"]}
            w["seq"] += 1
            save("state.json", w)
            print(base64.b64encode(json.dumps(env_obj).encode()).decode())
            return 0
        # --send=no: simulation / read (auth not enforced, like recording-mode simulation)
        if fault("sim_error", text):
            sys.stderr.write("error: stub RPC failure during simulation\n")
            return 1
        # CR-01 faults: a read that exits 0 with no value, or with extra output before a `null`.
        if fault("read_empty", text):
            return 0
        if fault("read_malformed", text):
            print("0")
            print("null")
            return 0
        # CR-01 final: a read that exits 0 printing an exact stdout value (e.g. "null" quoted).
        f = fault("read_raw", text)
        if f:
            sys.stdout.write(f["out"])
            return 0
        sim = json.loads(json.dumps(w))
        try:
            v = call(sim, cid, fn, fa, [])
        except ContractError as e:
            sys.stderr.write("❌ error: transaction simulation failed: HostError: Error(Contract, #%d)\n" % e.code)
            return 1
        print(cli_value(v))
        return 0
    if cmd in ("tx simulate", "tx sign", "tx hash", "tx send"):
        raw = sys.stdin.read().strip()
        env_obj = json.loads(base64.b64decode(raw))
        text = env_obj["text"]
        if cmd == "tx simulate":
            if fault("simulate", text):
                sys.stderr.write("error: stub RPC failure during simulation\n")
                return 1
            sim = json.loads(json.dumps(w))
            try:
                call(sim, env_obj["id"], env_obj["fn"], env_obj["args"], [])
            except ContractError as e:
                sys.stderr.write("❌ error: transaction simulation failed: HostError: Error(Contract, #%d)\n" % e.code)
                return 1
            env_obj["simulated"] = True
            print(base64.b64encode(json.dumps(env_obj).encode()).decode())
            return 0
        if cmd == "tx sign":
            if fault("sign", text):
                sys.stderr.write("error: stub signing failure\n")
                return 1
            env_obj["signer"] = opts["sign-with-key"]
            print(base64.b64encode(json.dumps(env_obj).encode()).decode())
            return 0
        if cmd == "tx hash":
            print(hashlib.sha256(json.dumps(env_obj, sort_keys=True).encode()).hexdigest())
            return 0
        violation("tx send used: submissions must go through the RPC sendTransaction")
        return 1
    violation("unexpected command: " + " ".join(argv))
    return 1


def curl(argv):
    if argv[:1] != ["-q"]:
        violation("curl without -q (ambient curl configuration allowed)")
    for need_flag in ("--proto", "--max-redirs", "--noproxy"):
        if need_flag not in argv:
            violation("curl without " + need_flag)
    if CTL.get("rpc_fail"):
        sys.stderr.write("curl: (7) stub: connection refused\n")
        return 7
    body = json.loads(argv[argv.index("-d") + 1])
    m = body["method"]
    if CTL.get("rpc_bad_json"):
        print('{"jsonrpc":"2.0","id":1,"result":"not-an-object"}')
        return 0
    if m == "getNetwork":
        net = {"testnet": TESTNET, "mainnet": PUBNET}.get(CTL.get("rpc_network", "testnet"), "Other Network")
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"passphrase": net, "protocolVersion": 23}}))
        return 0
    if m == "getLatestLedger":
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"id": "x", "sequence": world()["seq"], "protocolVersion": 23}}))
        return 0
    if m == "sendTransaction":
        xdr = body["params"]["transaction"]
        env_obj = json.loads(base64.b64decode(xdr))
        text = env_obj["text"]
        h = hashlib.sha256(json.dumps(env_obj, sort_keys=True).encode()).hexdigest()
        w = world()
        f = None
        for st in ("send_reject", "send_error_no_xdr", "try_again", "duplicate_unconfirmed", "duplicate_confirmed",
                   "lost", "lost_applied", "late", "malformed_send", "unknown_status", "block_send",
                   "send_reject_no_hash", "send_reject_bad_xdr", "send_reject_success_xdr", "send_reject_incomplete",
                   "send_reject_other_hash", "try_again_no_hash"):
            f = fault(st, text) if st not in ("late",) else None
            if f:
                f = st
                break
        if f is None and any(x["stage"] == "late" and x["match"] in text and x.get("times", 1) > 0 for x in CTL.get("faults", [])):
            f = "late"
        if f == "block_send":
            block()
        if f in (None, "duplicate_confirmed", "lost_applied", "late", "block_send"):
            w["ledger"][h] = apply_tx(w, env_obj, text)
            save("state.json", w)
        if f in ("lost", "lost_applied", "late"):
            sys.stderr.write("curl: (28) stub: operation timed out\n")
            return 28
        if f == "malformed_send":
            print('{"jsonrpc":"2.0","id":1,"result":{"stat')
            return 0
        res = {"hash": h, "latestLedger": w["seq"], "status": "PENDING"}
        if f == "send_reject":
            res.update(status="ERROR", errorResultXdr=b64("TransactionResult", {"fee_charged": "100", "result": "tx_bad_auth", "ext": "v0"}))
        elif f == "send_error_no_xdr":
            res.update(status="ERROR")
        elif f == "try_again":
            res.update(status="TRY_AGAIN_LATER")
        elif f in ("duplicate_unconfirmed", "duplicate_confirmed"):
            res.update(status="DUPLICATE")
        elif f == "unknown_status":
            res.update(status="SOMETHING_NEW")
        # CR-02: refusals that are incomplete, unbound or structurally invalid (never applied).
        reject_xdr = b64("TransactionResult", {"fee_charged": "100", "result": "tx_bad_auth", "ext": "v0"})
        if f == "send_reject_no_hash":
            res.update(status="ERROR", errorResultXdr=reject_xdr)
            del res["hash"]
        elif f == "send_reject_bad_xdr":
            res.update(status="ERROR", errorResultXdr=base64.b64encode(b"\x00\x00\x00\x00\x00\x00\x00d").decode())
        elif f == "send_reject_success_xdr":
            res.update(status="ERROR", errorResultXdr=b64("TransactionResult", {"fee_charged": "100", "result": {
                "tx_success": [{"op_inner": {"invoke_host_function": {"success": "00" * 32}}}]}, "ext": "v0"}))
        elif f == "send_reject_incomplete":
            res.update(status="ERROR", errorResultXdr=reject_xdr)
            del res["latestLedger"]
        elif f == "send_reject_other_hash":
            res.update(status="ERROR", errorResultXdr=reject_xdr, hash="ee" * 32)
        elif f == "try_again_no_hash":
            res.update(status="TRY_AGAIN_LATER")
            del res["hash"]
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": res}))
        return 0
    if m == "getTransaction":
        h = body["params"]["hash"]
        w = world()
        rec = w["ledger"].get(h)
        if rec is not None and rec.get("visible_after", 0) > rec.get("polls", 0):
            rec["polls"] = rec.get("polls", 0) + 1
            save("state.json", w)
            rec = None
        if rec is None or "envelope" not in rec:
            if rec is not None:  # upload/deploy records (submitted by the CLI itself)
                print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"status": rec["status"], "ledger": rec["ledger"]}}))
                return 0
            print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"status": "NOT_FOUND", "latestLedger": w["seq"]}}))
            return 0
        tr = {"tx_success": [{"op_inner": {"invoke_host_function": {"success": "00" * 32}}}]} if rec["status"] == "SUCCESS" \
            else {"tx_failed": [{"op_inner": {"invoke_host_function": "trapped"}}]}
        envelope = dict(rec["envelope"])
        if rec.get("wrong_target"):
            envelope["fn"] = "some_other_function"
        res = {"status": rec["status"], "ledger": rec["ledger"],
               "envelopeXdr": base64.b64encode(json.dumps(envelope).encode()).decode(),
               "resultXdr": b64("TransactionResult", {"fee_charged": "100", "result": tr, "ext": "v0"})}
        if rec.get("hash_mismatch"):
            res["txHash"] = "ff" * 32
        if not rec.get("no_meta"):
            res["resultMetaXdr"] = b64("TransactionMeta", {"v4": {"soroban_meta": {"ext": "v0",
                                       "return_value": rec["ret"] if rec["ret"] is not None else "void"}}})
        if not rec.get("no_diag"):
            res["events"] = {"diagnosticEventsXdr": [b64("DiagnosticEvent", e) for e in rec["events"]]}
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": res}))
        return 0
    print(json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "unknown method"}}))
    return 0


def sleep(argv):
    w = world()
    w["now_offset"] = int(w.get("now_offset", 0)) + int(argv[0])
    save("state.json", w)
    return 0


def toolchain():
    """Explicit selection (RUSTUP_TOOLCHAIN) wins; otherwise the machine default, deliberately different."""
    return CTL.get("rustc_version") or os.environ.get("RUSTUP_TOOLCHAIN") or CTL.get("default_toolchain", "1.99.0")


def cargo(argv):
    if argv[:1] == ["--version"]:
        print("cargo %s (stub 2026-11-05)" % toolchain())
        return 0
    if "--locked" not in argv:
        violation("cargo build without --locked")
    if not os.getcwd().endswith("/tools/claim-signer"):
        violation("cargo build not run from the signer directory: " + os.getcwd())
    if os.environ.get("RUSTUP_TOOLCHAIN") != "1.100.1":
        violation("cargo build without explicit RUSTUP_TOOLCHAIN=1.100.1")
    append("log", "cargo-build cwd=%s toolchain=%s" % (os.getcwd(), os.environ.get("RUSTUP_TOOLCHAIN")))
    target = argv[argv.index("--target-dir") + 1]
    os.makedirs(os.path.join(target, "release"), exist_ok=True)
    path = os.path.join(target, "release", "claim-signer")
    with open(path, "w") as f:
        f.write("#!/bin/bash\nexec %s -I %s signer:%s \"$@\"\n" % (sys.executable, os.path.abspath(__file__), D))
    os.chmod(path, 0o755)
    w = world()
    w["signer_path"] = path
    save("state.json", w)
    print("Finished release [optimized] target(s) (stub)")
    return 0


def rustc(argv):
    print("rustc %s (stub 2026-11-25)" % toolchain())
    return 0


def date(argv):
    """Virtual clock (RR-05): `date -u +FMT` formats the fixture time; anything else is refused."""
    if "-u" not in argv or not any(a.startswith("+") for a in argv):
        violation("date called without -u +FORMAT: " + " ".join(argv))
    fmt = [a for a in argv if a.startswith("+")][-1]
    if fmt == "+%s":
        print(vnow())
        return 0
    os.execv("/bin/date", ["/bin/date", "-u", "-r", str(vnow()), fmt])


def signer(argv):
    a = kv(argv)
    raw = sys.stdin.read()
    toks = raw.split()
    if len(toks) != 1 or not toks[0].startswith("S"):
        sys.stderr.write("claim-signer: stdin must contain exactly one Stellar secret seed\n")
        return 1
    seed = strkey_decode(toks[0])
    pub = pub_bytes_from_seed(seed).hex()
    if a.get("expect-public-key") and a["expect-public-key"] != pub:
        sys.stderr.write("claim-signer: the key on stdin does not match --expect-public-key\n")
        return 1
    created = vnow()
    until = created + int(a.get("valid-for-days", "30")) * 86400
    append("log", "claim-signer " + " ".join(argv))
    print("--data      %016x%016x" % (created, until))
    print("--signature %s%s" % (pub, "ab" * 64))
    return 0


def main():
    os.makedirs(D, exist_ok=True)
    who = sys.argv[1].split(":", 1)[0]
    argv = sys.argv[2:]
    append("env.log", who + " " + " ".join(sorted(os.environ.keys())))
    if who not in ("signer", "date"):
        append("log", (who + " " if who != "stellar" else "") + " ".join(argv))
    fn = {"stellar": stellar, "curl": curl, "sleep": sleep, "cargo": cargo, "rustc": rustc, "signer": signer, "date": date}[who]
    sys.exit(fn(argv))


if __name__ == "__main__":
    main()
