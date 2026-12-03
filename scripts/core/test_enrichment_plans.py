"""Unit tests for the pure improvement planners (ctor_plan, globals_plan,
string_anchor_match).  No Ghidra required -- run with::

    python scripts/core/test_enrichment_plans.py
    # or: pytest scripts/core/test_enrichment_plans.py
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def _load(name):
    # core/ and commonlibvr/ both ship a ctor_plan / globals_plan; import by
    # path under a private name so a full-suite run never mixes them up.
    spec = importlib.util.spec_from_file_location(
        'core_test_' + name, os.path.join(HERE, name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ctor_plan = _load('ctor_plan')
globals_plan = _load('globals_plan')
sam = _load('string_anchor_match')


# --------------------------------------------------------------------------
# ctor_plan
# --------------------------------------------------------------------------
def test_is_ctor():
    assert ctor_plan.is_ctor('TESObjectWEAP::TESObjectWEAP', 'TESObjectWEAP')
    assert ctor_plan.is_ctor('Crime_ctor', 'Crime')
    assert ctor_plan.is_ctor('RE::Actor::constructor', 'Actor')
    # negatives
    assert not ctor_plan.is_ctor('DoActor', 'Actor')          # 'ctor' substring only
    assert not ctor_plan.is_ctor('TESObjectWEAP::GetName', 'TESObjectWEAP')
    assert not ctor_plan.is_ctor('', 'Actor')


def test_field_label():
    assert ctor_plan.field_label('a_object') == 'object'
    assert ctor_plan.field_label('p_count') == 'count'
    # param_ prefix stripped -> '3': never a field name.
    assert ctor_plan.field_label('param_3') is None
    assert ctor_plan.field_label('param3') is None
    assert ctor_plan.field_label('a_2') is None
    assert ctor_plan.field_label('a_x[1]') is None
    assert ctor_plan.field_label('a_obj ref') is None
    assert ctor_plan.field_label('a__count2') == '_count2'
    # noise names drop
    assert ctor_plan.field_label('this') is None
    assert ctor_plan.field_label('a_') is None
    assert ctor_plan.field_label('') is None
    assert ctor_plan.field_label(None) is None
    # real name survives
    assert ctor_plan.field_label('a_interval') == 'interval'


def test_best_ctor():
    assert ctor_plan.best_ctor([('a', 0), ('b', 5), ('c', 3)]) == 'b'
    assert ctor_plan.best_ctor([('a', 2), ('b', 2)]) == 'a'        # tie -> first
    assert ctor_plan.best_ctor([('a', 0), ('b', 0)]) is None       # none assign
    assert ctor_plan.best_ctor([]) is None


# --------------------------------------------------------------------------
# globals_plan
# --------------------------------------------------------------------------
def test_aggregate_and_confidence():
    obs = [
        (0x1000, 'PlayerCharacter', 'FUN_a'),
        (0x1000, 'PlayerCharacter', 'FUN_b'),
        (0x2000, 'TESDataHandler', 'FUN_c'),         # single site -> medium
        (0x3000, 'Actor', 'FUN_d'),                  # competing
        (0x3000, 'Actor', 'FUN_e'),
        (0x3000, 'TESObjectREFR', 'FUN_f'),          # minority
    ]
    agg = globals_plan.aggregate_global_types(obs)
    assert agg[0x1000]['type'] == 'PlayerCharacter'
    assert globals_plan.global_confidence(agg[0x1000]) == 'high'   # 2 sites, 1 class
    assert globals_plan.global_confidence(agg[0x2000]) == 'medium'  # 1 site
    # 0x3000: Actor 2 of 3 -> majority but competing -> medium
    assert agg[0x3000]['type'] == 'Actor'
    assert globals_plan.global_confidence(agg[0x3000]) == 'medium'


def test_globals_low_confidence_even_split():
    obs = [(0x9000, 'A', 'c1'), (0x9000, 'B', 'c2')]
    agg = globals_plan.aggregate_global_types(obs)
    assert globals_plan.global_confidence(agg[0x9000]) == 'low'


def test_to_rows_orders_high_first():
    obs = [
        (0x2000, 'TESDataHandler', 'c'),                      # medium
        (0x1000, 'PlayerCharacter', 'a'), (0x1000, 'PlayerCharacter', 'b'),  # high
    ]
    rows = globals_plan.to_rows(globals_plan.aggregate_global_types(obs))
    assert rows[0][0] == 0x1000 and rows[0][2] == 'high'


# --------------------------------------------------------------------------
# string_anchor_match
# --------------------------------------------------------------------------
def test_timer_name():
    assert sam.timer_name('TthkbWorld::step') == 'hkbWorld::step'
    assert sam.timer_name('LtBSOffsetAnimationGenerator::generate') == \
        'BSOffsetAnimationGenerator::generate'
    assert sam.timer_name('hkbWorld::step') is None          # no Lt/Tt prefix
    assert sam.timer_name('Tt has a space here') is None


def test_message_name():
    assert sam.message_name(
        'BGSSaveLoadManager::CopySaveGamesFromHost: failed to read header') == \
        'BGSSaveLoadManager::CopySaveGamesFromHost'
    assert sam.message_name('GFxDrawText::Display - text is not ready yet') == \
        'GFxDrawText::Display'
    # hk* excluded, too-short message excluded, deep nesting excluded
    assert sam.message_name('hkThing::foo: bar baz qux') is None
    assert sam.message_name('A::b: two') is None             # <3 words after
    assert sam.message_name('short') is None


def test_message_name_refuses_what_scored_wrong_on_new_vegas():
    # no ``:`` / `` - `` opener: a name merely followed by words
    assert sam.message_name(
        'BGSSaveLoadManager::CopySaveGamesFromHost failed to read header') is None
    # data members and settings name data, not the function
    assert sam.message_name('BSTaskThread::sPauseSleepValue: set to a new value') is None
    assert sam.message_name('Foo::m_count: is out of range here') is None
    assert sam.message_name('Foo::kMaxItems: exceeded by the caller list') is None
    assert sam.message_name('Foo::fScale - must be above zero always') is None
    # a message about another symbol or a call is about something else
    assert sam.message_name('CSpeedTreeRT::LoadTree: CSpeedTreeRT::Load failed now') is None
    assert sam.message_name('Foo::Update: was called while unloading the cell') is None
    # an ordinary method still qualifies
    assert sam.message_name('Foo::Update: cell is not loaded yet') == 'Foo::Update'


def test_telemetry_name():
    assert sam.telemetry_name('bnet::Telemetry::Log', {'bnet'}) == 'bnet::Telemetry::Log'
    assert sam.telemetry_name('hkCachedHashMap::Elem', {'bnet'}) is None  # ns not allowed
    assert sam.telemetry_name('bnet::X', set()) is None      # empty allowlist


def test_resolve_consensus():
    # one function, one consistent name, name unique -> applied
    by_func = {0x10: ('fA', {'Foo::bar'}), 0x20: ('fB', {'Baz::qux'})}
    plan, ambiguous = sam.resolve(by_func)
    assert (0x10, 'Foo::bar') in plan and (0x20, 'Baz::qux') in plan
    assert not ambiguous


def test_resolve_ambiguous():
    # same name from two functions -> ambiguous, not guessed
    by_func = {0x10: ('fA', {'Foo::bar'}), 0x20: ('fB', {'Foo::bar'})}
    plan, ambiguous = sam.resolve(by_func)
    assert not plan and 'Foo::bar' in ambiguous
    # one function, two names -> ambiguous
    by_func2 = {0x30: ('fC', {'A::b', 'C::d'})}
    plan2, ambiguous2 = sam.resolve(by_func2)
    assert not plan2 and ambiguous2


def _run():
    n = 0
    for name, fn in sorted(globals().items()):
        if name.startswith('test_') and callable(fn):
            fn()
            print('  ok', name)
            n += 1
    print('%d tests passed' % n)


if __name__ == '__main__':
    _run()
