import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_name_table as ant  # noqa: E402
import export_function_features as eff  # noqa: E402
import port_names_by_body as pb  # noqa: E402
import port_names_fuzzy as pf  # noqa: E402

SRC, DST = "a" * 64, "b" * 64


def rec(rva, name=None, source=None, size=64, insns=16, thunk=0, fid=0, calls=(), fnrefs=(),
        strings=(), vtables=(), types=(), imports=(), consts=()):
    return {"rva": rva, "name": name or "FUN_{:x}".format(rva),
            "source": source or ("USER_DEFINED" if name else "DEFAULT"), "thunk": thunk,
            "fid": fid, "size": size, "insns": insns, "calls": list(calls),
            "fnrefs": list(fnrefs), "strings": list(strings), "vtables": list(vtables),
            "types": list(types), "imports": list(imports), "consts": list(consts)}


def side(records, sha=SRC, options=None):
    return pf.Side({"exe_sha256": sha, "program": "/X"}, {r["rva"]: r for r in records}, options)


def run(source, target, seeds=(), options=None):
    matcher = pf.FuzzyMatcher(side(source, SRC, options), side(target, DST, options), seeds,
                              options)
    accepted, refused = matcher.run()
    return matcher, accepted, refused


def test_tokens_constants_paths_and_weights():
    assert pf.distinctive_constant(0x44494445)
    for value in (0x1000, 0x10000, 0xFFFF, 0x3F800000, 0x7FFFFFFF, 0xFFFFFFFE, 0x186A0,
                  0xFFFFFFFFFFFFFFF0):
        assert not pf.distinctive_constant(value), hex(value)
    assert pf.path_token("C:\\_Fallout4\\Code\\TES\\Actor.cpp") == "p:actor.cpp"
    assert pf.path_token("d:/project76/code/net/Session.h") == "p:session.h"
    assert pf.path_token("Actor.cpp") is None and pf.path_token("Failed: %s") is None
    options = pf.Options()
    assert pf.token_weight("s:Actor update failed", options) == 2
    assert pf.token_weight("s:Grab", options) == 1
    assert pf.token_weight("s:%s: %d", options) == 0
    assert pf.token_weight("v:.?AVActor@@", options) == 2
    assert pf.token_weight("t:.?AVActor@@", options) == 1
    assert pf._increasing([(0, 5), (1, 1), (2, 2), (3, 9), (4, 3)]) == [(1, 1), (2, 2), (4, 3)]


def test_thunks_and_jump_stubs_are_seen_through():
    s = side([rec(0x1000, calls=[0x7000, 0x7100]), rec(0x7000, thunk=1, calls=[0x2000]),
              rec(0x7100, insns=1, calls=[0x7000]), rec(0x2000)])
    assert s.calls[0x1000] == (0x2000,)
    assert 0x7000 not in s.eligible and 0x7100 not in s.eligible
    assert s.callers[0x2000] == {0x1000}


def test_unique_long_strings_anchor_and_short_or_shared_ones_do_not():
    source = [rec(0x1000, "Actor::Update", strings=["Actor update failed: %s"]),
              rec(0x2000, "Foo::Bar", strings=["abc"]),
              rec(0x3000, "Shared::A", strings=["Shared message here"]),
              rec(0x3100, "Shared::B", strings=["Shared message here"])]
    target = [rec(0x9000, strings=["Actor update failed: %s"]), rec(0x9100, strings=["abc"]),
              rec(0x9200, strings=["Shared message here"]),
              rec(0x9300, strings=["Shared message here"])]
    matcher, accepted, _refused = run(source, target)
    assert matcher.pair == {0x1000: 0x9000} and accepted["string"] == 1
    assert matcher.evidence(0x1000).score == 1.0


def test_conflicting_anchors_refuse_the_function_for_every_rule():
    source = [rec(0x1000, strings=["Alpha message one", "Beta message two"]),
              rec(0x5000, "Parent::Run", calls=[0x1000])]
    target = [rec(0x9000, strings=["Alpha message one"]),
              rec(0x9100, strings=["Beta message two"]), rec(0x9500, calls=[0x9000])]
    matcher, _accepted, refused = run(source, target, seeds=[(0x5000, 0x9500)])
    assert matcher.stats["anchor-conflict-source"] == 1 and 0x1000 not in matcher.pair
    assert refused["anchor-conflict"] == 1          # the callee gap the seed proposed
    source = [rec(0x1000, strings=["Alpha message one"]), rec(0x2000, strings=["Beta message two"])]
    target = [rec(0x9000, strings=["Alpha message one", "Beta message two"])]
    matcher, _accepted, _refused = run(source, target)
    assert matcher.stats["anchor-conflict-target"] == 1 and not matcher.pair


def test_weak_anchors_wait_for_call_graph_support():
    source = [rec(0x1000, consts=[0x12345678], calls=[0x2000]),
              rec(0x2000, strings=["Unique callee string"])]
    target = [rec(0x9000, consts=[0x12345678], calls=[0x9200]),
              rec(0x9200, strings=["Unique callee string"])]
    matcher, accepted, _refused = run(source, target)
    assert matcher.pair == {0x1000: 0x9000, 0x2000: 0x9200}
    assert matcher.info[0x1000][0] == "const" and matcher.info[0x1000][2] == 2
    matcher, accepted, refused = run(
        [rec(0x1000, consts=[0x12345678])], [rec(0x9000, consts=[0x12345678])])
    assert not matcher.pair and refused["weak-support"] == 1


def test_callee_gaps_between_matched_calls_propagate_and_wider_gaps_do_not():
    source = [rec(0x5000, "P", calls=[0x1000, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500]),
              rec(0x1000, "A", strings=["first anchored callee"]), rec(0x1100, "X::Run"),
              rec(0x1200, "B", strings=["second anchored callee"]), rec(0x1300, "Y1"),
              rec(0x1400, "Y2"), rec(0x1500, "C", strings=["third anchored callee"])]
    target = [rec(0x9500, calls=[0x9000, 0x9100, 0x9200, 0x9300, 0x9400, 0x9600]),
              rec(0x9000, strings=["first anchored callee"]), rec(0x9100),
              rec(0x9200, strings=["second anchored callee"]), rec(0x9300), rec(0x9400),
              rec(0x9600, strings=["third anchored callee"])]
    matcher, accepted, _refused = run(source, target, seeds=[(0x5000, 0x9500)])
    assert matcher.pair[0x1100] == 0x9100 and matcher.info[0x1100][0] == "callee"
    assert "gap-call" in matcher.info[0x1100][1]
    assert 0x1300 not in matcher.pair and 0x1400 not in matcher.pair
    assert accepted["seed"] == 1 and accepted["string"] == 3


def test_a_function_proposed_with_two_partners_is_refused():
    common = ["common text"]
    source = [rec(0x5000, "P1", calls=[0x1000], strings=["parent one marker"]),
              rec(0x5100, "P2", calls=[0x1000], strings=["parent two marker"]),
              rec(0x1000, "X", strings=common)]
    target = [rec(0x9500, calls=[0x9100], strings=["parent one marker"]),
              rec(0x9600, calls=[0x9200], strings=["parent two marker"]),
              rec(0x9100, strings=common), rec(0x9200, strings=common)]
    matcher, _accepted, refused = run(source, target)
    assert matcher.pair == {0x5000: 0x9500, 0x5100: 0x9600}
    assert refused["ambiguous-source"] == 2


def test_size_and_feature_gates_refuse_unlike_bodies():
    matcher, _a, refused = run([rec(0x1000, size=64, strings=["Unique size message"])],
                               [rec(0x9000, size=1024, strings=["Unique size message"])])
    assert not matcher.pair and refused["size-mismatch"] == 1
    others = ["other text one", "other text two", "other text three", "other text four"]
    matcher, _a, refused = run([rec(0x1000, strings=["Unique inline message"])],
                               [rec(0x9000, strings=["Unique inline message"] + others)])
    assert not matcher.pair and refused["features-disagree"] == 1


def test_pairs_resting_on_the_call_graph_alone_need_closer_sizes():
    def build(strings):
        source = [rec(0x5000, "P", calls=[0x1000, 0x1100, 0x1200]),
                  rec(0x1000, "A", strings=["first anchored callee"]),
                  rec(0x1100, "X", strings=strings),
                  rec(0x1200, "B", strings=["second anchored callee"]),
                  rec(0x1300, "Z", strings=strings)]
        target = [rec(0x9500, calls=[0x9000, 0x9100, 0x9200]),
                  rec(0x9000, strings=["first anchored callee"]),
                  rec(0x9100, size=200, strings=strings),
                  rec(0x9200, strings=["second anchored callee"]),
                  rec(0x9300, strings=strings)]
        return run(source, target, seeds=[(0x5000, 0x9500)])
    matcher, _accepted, refused = build([])
    assert 0x1100 not in matcher.pair and refused["size-mismatch"] == 1
    matcher, _accepted, _refused = build(["text two functions share"])
    assert matcher.pair[0x1100] == 0x9100 and matcher.info[0x1100][0] == "callee"


def test_pairs_the_final_call_graph_contradicts_are_dropped_and_rematched():
    source = [rec(0x1000, "S1", strings=["Alpha unique message"])]
    target = [rec(0x9000, strings=["Alpha unique message"]), rec(0x9F00)]
    for i in range(3):
        source += [rec(0x2000 + i * 0x100, "C{}".format(i), calls=[0x1000, 0x3000 + i * 0x100],
                       strings=["caller {} marker".format(i)]),
                   rec(0x3000 + i * 0x100, "E{}".format(i), strings=["leaf {} marker".format(i)])]
        target += [rec(0xA000 + i * 0x100, calls=[0x9F00, 0xB000 + i * 0x100],
                       strings=["caller {} marker".format(i)]),
                   rec(0xB000 + i * 0x100, strings=["leaf {} marker".format(i)]),
                   rec(0xC000 + i * 0x100, calls=[0x9000])]
    matcher, _accepted, refused = run(source, target)
    assert 0x1000 not in matcher.pair and matcher.stats["verify-dropped"] == 1
    assert refused["verify-dropped"] == 1 and matcher.stats["passes"] == 2
    assert all(matcher.pair[0x2000 + i * 0x100] == 0xA000 + i * 0x100 for i in range(3))


def test_seeds_win_and_conflicting_seeds_are_dropped():
    source = [rec(0x1000, strings=["Seeded message text"]), rec(0x2000), rec(0x2100)]
    target = [rec(0x9000, strings=["Seeded message text"]), rec(0x9100), rec(0x9200)]
    matcher, accepted, _refused = run(source, target, seeds=[
        (0x1000, 0x9100), (0x2000, 0x9200), (0x2100, 0x9200), (0x4444, 0x9000)])
    assert matcher.pair == {0x1000: 0x9100} and accepted == {"seed": 1}
    assert matcher.stats["anchor-contradicts-seed"] == 1
    assert matcher.stats["seed-conflict"] == 2 and matcher.stats["seed-not-matchable"] == 1
    rows, _stats = pf.port_rows(matcher)
    assert rows == []                                   # seeds are ported by their own table


def test_porting_follows_body_port_rules_and_reports_precision():
    def pair(n, src_name, dst_name=None, src_source=None, dst_source=None, fid=0):
        text = "message for pair number {}".format(n)
        return (rec(0x1000 + n * 0x100, src_name, src_source, fid=fid, strings=[text]),
                rec(0x9000 + n * 0x100, dst_name, dst_source, strings=[text]))
    rows = [pair(0, "Actor::Update", "Actor::Update", dst_source="IMPORTED"),
            pair(1, None),                               # unnamed source
            pair(2, "Actor::Func12"),                    # slot placeholder
            pair(3, "Dup::Name"),                        # shared on the source side
            pair(4, "Guess::Name", fid=1),               # Function ID guess
            pair(5, "Actor::Kill"),                      # the target has it elsewhere
            pair(6, "Actor::Walk", "Actor::Run", dst_source="ANALYSIS"),
            pair(7, "Actor::Jump", "Character::Jump", dst_source="IMPORTED")]
    source = [s for s, _t in rows] + [rec(0x8000, "Dup::Name")]
    target = [t for _s, t in rows] + [rec(0x8800, "Actor::Kill", "IMPORTED")]
    matcher, accepted, _refused = run(source, target)
    assert accepted["string"] == 8
    ported, stats = pf.port_rows(matcher)
    assert sorted((dst, name) for dst, name, _src in ported) == [
        (0x9000, "Actor::Update"), (0x9600, "Actor::Walk"), (0x9700, "Actor::Jump")]
    assert stats["source-unnamed"] == 2 and stats["source-name-shared"] == 1
    assert stats["source-fid-guess"] == 1 and stats["target-name-elsewhere"] == 1
    report = pf.precision(matcher, ported)
    assert report["string", "same"] == 1 and report["string", "differs"] == 1
    assert report["string", "same-leaf"] == 1
    report = pf.precision(matcher, ported, truth_sources={"IMPORTED"})
    assert report["string", "target-other-source"] == 1 and report["string", "differs"] == 0
    held = pf.check_pairs(matcher, {0x1000: 0x9000, 0x1100: 0x9200})
    assert held["string", "agree"] == 1 and held["string", "conflict"] == 2


def _features(tmp_path, name, sha, records, partial=False):
    return str(eff.write_features(tmp_path / name, {"exe_sha256": sha, "program": "/G/" + name,
                                                    "partial": partial}, records))


def test_seed_files_must_bind_both_executables(tmp_path):
    table = tmp_path / "body_port.csv"
    pb.write_table(str(table), DST, SRC, [(0x9000, "Actor::Update", "body src=0x1000"),
                                          (0x9100, "Actor::Kill", "ref src=0x1100")])
    assert pf.read_seed_pairs(str(table), SRC, DST) == [(0x1000, 0x9000), (0x1100, 0x9100)]
    with pytest.raises(pf.SeedError):
        pf.read_seed_pairs(str(table), "c" * 64, DST)
    pairs = tmp_path / "pairs.csv"
    pb.write_pairs(str(pairs), DST, SRC, {0x1000: (0x9000, "body"), 0x1200: (0x9200, "ref")}, "t")
    assert pf.read_seed_pairs(str(pairs), SRC, DST) == [(0x1000, 0x9000), (0x1200, 0x9200)]
    with pytest.raises(pf.SeedError):
        pf.read_seed_pairs(str(pairs), DST, SRC)
    unbound = tmp_path / "unbound.csv"
    unbound.write_text("{}\n# exe_sha256={}\n# source=x\nrva,name,kind,evidence\n"
                       "0x9000,A::B,func,src=0x1000\n".format(ant.MAGIC, DST), encoding="utf-8")
    with pytest.raises(pf.SeedError):
        pf.read_seed_pairs(str(unbound), SRC, DST)


def test_main_writes_a_bound_name_table_review_and_pairs(tmp_path, capsys):
    source = _features(tmp_path, "src.jsonl.gz", SRC, [
        rec(0x1000, "Actor::Update", strings=["Actor update failed: %s"], calls=[0x1100]),
        rec(0x1100, "Actor::UpdateImpl", strings=["update impl marker text"]),
        rec(0x1200, "Actor::Seeded")])
    target = _features(tmp_path, "dst.jsonl.gz", DST, [
        rec(0x9000, strings=["Actor update failed: %s"], calls=[0x9100]),
        rec(0x9100, strings=["update impl marker text"]), rec(0x9200)])
    seeds = tmp_path / "seeds.csv"
    pb.write_pairs(str(seeds), DST, SRC, {0x1200: (0x9200, "body")}, "t")
    check = tmp_path / "check.csv"
    pb.write_pairs(str(check), DST, SRC, {0x1000: (0x9000, "body")}, "t")
    out, review, pairs_out = tmp_path / "tables", tmp_path / "review", tmp_path / "p.csv"
    assert pf.main(["--source", source, "--target", target, "--seed", str(seeds),
                    "--check", str(check), "--out-dir", str(out), "--review-dir", str(review),
                    "--pairs-out", str(pairs_out)]) == 0
    table = out / DST[:12] / "fuzzy_port_{}.csv".format(SRC[:12])
    meta, rows = ant.read_table(str(table))
    assert meta["exe_sha256"] == DST and meta["source"] == "fuzzy_port_" + SRC[:12]
    assert pf.read_seed_pairs(str(table), SRC, DST) == [(0x1000, 0x9000), (0x1100, 0x9100)]
    assert [(rva, name) for rva, name, _k, _e in rows] == [
        (0x9000, "Actor::Update"), (0x9100, "Actor::UpdateImpl")]
    evidence = rows[0][3].split()
    assert evidence[0] == "string" and evidence[1].startswith("score=")
    assert evidence[-1] == "src=0x1000"
    assert len(list(review.iterdir())) == 1
    assert len(pb.read_pairs(str(pairs_out))[1]) == 3
    printed = capsys.readouterr().out
    assert "check     string   100.0% agree" in printed


def test_main_refuses_partial_exports_and_one_executable_twice(tmp_path):
    full = _features(tmp_path, "a.jsonl.gz", SRC, [rec(0x1000)])
    partial = _features(tmp_path, "b.jsonl.gz", DST, [rec(0x9000)], partial=True)
    dirs = ["--out-dir", str(tmp_path / "t"), "--review-dir", str(tmp_path / "r")]
    with pytest.raises(SystemExit):
        pf.main(["--source", full, "--target", partial] + dirs)
    with pytest.raises(SystemExit):
        pf.main(["--source", full, "--target", full] + dirs)
    target = _features(tmp_path, "c.jsonl.gz", DST, [rec(0x9000)])
    pairs = tmp_path / "pairs.csv"
    pb.write_pairs(str(pairs), DST, SRC, {0x1000: (0x9000, "body")}, "t")
    with pytest.raises(SystemExit):              # a held-out check must not also seed
        pf.main(["--source", full, "--target", target, "--seed", str(pairs),
                 "--check", str(pairs)] + dirs)
    assert not (tmp_path / "t").exists() and not (tmp_path / "r").exists()
