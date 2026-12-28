"""Regression tests for scripts/havok/apply_this.py (qualified function matching)."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
CORE_DIR = HERE.parent / 'core'
for d in (HERE, CORE_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import apply_this  # noqa: E402
import fake_ghidra as fg  # noqa: E402


def test_lead_regex_matches_plain_and_re_namespaced_havok_classes():
    assert apply_this.LEAD_RE.match('hkpWorld::addEntity').group(1) == 'hkpWorld'
    assert apply_this.LEAD_RE.match('RE::bhkWorld::stepDeltaTime').group(1) == 'bhkWorld'
    assert apply_this.LEAD_RE.match('addEntity') is None


def test_run_uses_qualified_getName_true_to_type_this():
    prev = fg.install()
    try:
        hk_world = fg.StructureDataType('/Havok', 'hkpWorld', 0x40)
        bhk_world = fg.StructureDataType('/Havok', 'bhkWorld', 0x50)

        class _Param:
            def __init__(self, dt_name):
                self._dt = fg.DataType('/', dt_name, 8)
                self.retyped = None
            def getName(self):
                return 'this'
            def getDataType(self):
                return self._dt
            def setDataType(self, dt, src):
                self._dt = dt
                self.retyped = (dt, src)

        class _Func:
            def __init__(self, leaf, qualified, entry_off, p0_type='undefined8'):
                self._leaf = leaf
                self._qual = qualified
                self._entry = fg.Address(entry_off)
                self.p0 = _Param(p0_type)
            def getName(self, include_ns=False):
                return self._qual if include_ns else self._leaf
            def getCallingConventionName(self):
                return '__thiscall'
            def getEntryPoint(self):
                return self._entry
            def getParameters(self):
                return [self.p0]

        f1 = _Func('addEntity', 'hkpWorld::addEntity', 0x140001000)
        f2 = _Func('step', 'RE::bhkWorld::step', 0x140001100)
        f3 = _Func('keepMe', 'hkpWorld::keepMe', 0x140001200, p0_type='hkpWorld *')

        cat = SimpleNamespace(getDataTypes=lambda: [hk_world, bhk_world])
        dtm = SimpleNamespace(getCategory=lambda _p: cat)
        blk = SimpleNamespace(isExecute=lambda: True, getStart=lambda: fg.Address(0x140001000), getSize=lambda: 0x1000)
        mem = SimpleNamespace(getBlock=lambda _a: blk)
        fm = SimpleNamespace(getFunctions=lambda _fwd: [f1, f2, f3], getFunctionAt=lambda _a: None)
        st = SimpleNamespace(
            getAllSymbols=lambda _inc: [],
            getSymbolIterator=lambda *_a: [],
        )
        af = SimpleNamespace(getDefaultAddressSpace=lambda: SimpleNamespace(getAddress=lambda x: fg.Address(x)))
        prog = SimpleNamespace(
            getName=lambda: 'Fallout4.exe',
            getDataTypeManager=lambda: dtm,
            getFunctionManager=lambda: fm,
            getSymbolTable=lambda: st,
            getMemory=lambda: mem,
            getAddressFactory=lambda: af,
            getDefaultPointerSize=lambda: 8,
            startTransaction=lambda _l: 1,
            endTransaction=lambda _t, _c: True,
            save=lambda *_a: None,
        )

        apply_this.run(prog, dry_run=False, monitor=None)
        assert f1.p0.retyped is not None and f1.p0.retyped[0].target is hk_world
        assert f2.p0.retyped is not None and f2.p0.retyped[0].target is bhk_world
        assert f3.p0.retyped is None
    finally:
        fg.uninstall(prev)
