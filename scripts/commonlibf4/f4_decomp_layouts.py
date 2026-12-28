"""CC0-1.0 Fallout 4 struct stub fills, source-header descriptions, and verified
``BSScript::IVirtualMachine`` vtable slots from ``momusdigital/f4_decomp``.

Conservative by design:
  * Only fills ``0``-byte opaque stubs or missing types (NEVER overwrites a
    non-zero layout parsed from CommonLibF4 / CommonLibF4VR or patched by
    ``f4_layouts.py``).
  * Attaches original Bethesda / Havok source header paths (loaded from
    ``refs/f4_decomp_header_paths.json``) onto matching structs as descriptive
    provenance metadata without altering sizes or field offsets.
  * Records the 62 exact ``BSScript::IVirtualMachine`` virtual slots verified
    byte-for-byte against ``0x14307a9c8`` in Fallout 4 1.10.163 (noting VS2012
    reverse overload ordering and slot 50's ``GetErrorLogger`` shift vs 2019 PDB).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
HEADER_PATHS_JSON = SCRIPT_DIR / "refs" / "f4_decomp_header_paths.json"


def _field(name: str, type_: str, offset: int, size: int) -> dict:
    return {"name": name, "type": type_, "offset": offset, "size": size}


# Verified against f4_decomp/include/BSFaceGenAnimationData.h (size 0x2e8)
_BSFACEGEN_ANIMATION_DATA = {
    "name": "BSFaceGenAnimationData",
    "full_name": "RE::BSFaceGenAnimationData",
    "record_kind": "class",
    "size": 0x2E8,
    "category": "/CommonLibF4/RE",
    "has_vtable": True,
    "bases": ["RE::NiExtraData"],
    "pdb_bases": [("RE::NiExtraData", 0)],
    "fields": [
        _field("NiExtraData_base", "bytes:24", 0x00, 0x18),
        _field("CurrentMorphData", "arr:f32:54", 0x18, 0xD8),
        _field("CurrentSpeechMorphData", "arr:f32:54", 0xF0, 0xD8),
        _field("CurrentEmotionalStateData", "arr:f32:54", 0x1C8, 0xD8),
        _field("fCurrentSpeechTime", "f32", 0x2A0, 4),
        _field("EmotionalIdleHandle", "u32", 0x2A4, 4),
        _field("eBlinkState", "u32", 0x2A8, 4),
        _field("fBlinkTime", "f32", 0x2AC, 4),
        _field("fLidsFollowingEyes", "f32", 0x2B0, 4),
        _field("AnimLock", "struct:RE::BSSpinLock", 0x2B4, 8),
        _field("hLipSynchAnim", "u64", 0x2C0, 8),
        _field("hCurrentSound", "struct:RE::BSSoundHandle", 0x2C8, 8),
        _field("sExpression", "struct:RE::BSFixedString", 0x2D0, 8),
        _field("bChangedLastUpdate", "bool", 0x2D8, 1),
        _field("bMustUpdate", "bool", 0x2D9, 1),
        _field("bDoNotUpdateNextTime", "bool", 0x2DA, 1),
        _field("bDead", "bool", 0x2DB, 1),
        _field("eSex", "i32", 0x2DC, 4),
        _field("ucLipSynchState", "enum:RE::BSFaceGenAnimationData::LIP_SYNC_STATE:4", 0x2E0, 4),
        _field("pad_02e4", "bytes:4", 0x2E4, 4),
    ],
    "description": "Original header: shared/bsfacegen/bsfacegenanimationdata.h (f4_decomp CC0-1.0)",
}

_LIP_SYNC_STATE_ENUM = {
    "name": "LIP_SYNC_STATE",
    "full_name": "RE::BSFaceGenAnimationData::LIP_SYNC_STATE",
    "size": 4,
    "category": "/CommonLibF4/RE",
    "values": [
        ("LIP_SYNC_STATE_NONE", 0),
        ("LIP_SYNC_STATE_PLAYING", 1),
        ("LIP_SYNC_STATE_ENDING", 2),
        ("LIP_SYNC_STATE_NO_LIP", 3),
    ],
}

# Verified against f4_decomp/include/hkAabb16.h (size 0x10)
_HKAABB16 = {
    "name": "hkAabb16",
    "full_name": "RE::hkAabb16",
    "record_kind": "struct",
    "size": 0x10,
    "category": "/CommonLibF4/RE",
    "has_vtable": False,
    "bases": [],
    "fields": [
        _field("m_min", "arr:u16:3", 0x0, 6),
        _field("m_key", "u16", 0x6, 2),
        _field("m_max", "arr:u16:3", 0x8, 6),
        _field("m_key1", "u16", 0xE, 2),
    ],
    "description": "Original header: havok/common/base/types/geometry/aabb16/hkaabb16.h (f4_decomp CC0-1.0)",
}

# Verified against f4_decomp/include/hkbContext.h (size 0x60)
_HKB_CONTEXT = {
    "name": "hkbContext",
    "full_name": "RE::hkbContext",
    "record_kind": "class",
    "size": 0x60,
    "category": "/CommonLibF4/RE",
    "has_vtable": False,
    "bases": [],
    "fields": [
        _field("m_character", "ptr", 0x00, 8),
        _field("m_rootBehavior", "ptr", 0x08, 8),
        _field("m_behavior", "ptr", 0x10, 8),
        _field("m_nodeToIndexMap", "ptr", 0x18, 8),
        _field("m_eventQueue", "ptr", 0x20, 8),
        _field("m_sharedEventQueue", "ptr", 0x28, 8),
        _field("m_generatorOutputListener", "ptr", 0x30, 8),
        _field("m_syncVariableSetup", "ptr", 0x38, 8),
        _field("m_eventTriggeredTransition", "bool", 0x40, 1),
        _field("m_nodeIdToInternalState", "ptr", 0x48, 8),
        _field("m_physicsInterface", "ptr", 0x50, 8),
        _field("m_attachmentManager", "ptr", 0x58, 8),
    ],
    "description": "Original header: havok/behavior/behavior/context/hkbcontext.h (f4_decomp CC0-1.0)",
}

# Verified against f4_decomp/include/hkbGeneratorOutput.h (size 0x10)
_HKB_GENERATOR_OUTPUT = {
    "name": "hkbGeneratorOutput",
    "full_name": "RE::hkbGeneratorOutput",
    "record_kind": "class",
    "size": 0x10,
    "category": "/CommonLibF4/RE",
    "has_vtable": False,
    "bases": [],
    "fields": [
        _field("m_tracks", "ptr", 0x00, 8),
        _field("m_deleteTracks", "bool", 0x08, 1),
    ],
    "description": "Original header: havok/behavior/behavior/generator/hkbgeneratoroutput.h (f4_decomp CC0-1.0)",
}

_STUB_FILLS = (
    _BSFACEGEN_ANIMATION_DATA,
    _HKAABB16,
    _HKB_CONTEXT,
    _HKB_GENERATOR_OUTPUT,
)

# All 62 exact virtual slots of BSScript::IVirtualMachine verified against
# ??_7IVirtualMachine@BSScript@@6B@ (0x14307a9c8) in Fallout 4 1.10.163.
IVIRTUALMACHINE_VTABLE_SLOTS: Tuple[Tuple[int, str], ...] = (
    (0, "~IVirtualMachine"),
    (1, "SetLoader"),
    (2, "SetLinkedCallback"),
    (3, "Update"),
    (4, "UpdateTasklets"),
    (5, "SetOverstressed"),
    (6, "IsCompletelyFrozen"),
    (7, "RegisterObjectType"),
    (8, "GetScriptObjectType"),
    (9, "GetScriptObjectType"),
    (10, "GetScriptObjectTypeNoLoad"),
    (11, "GetScriptObjectTypeNoLoad"),
    (12, "GetTypeIDForScriptObject"),
    (13, "GetScriptObjectsWithATypeID"),
    (14, "GetParentNativeType"),
    (15, "TypeIsValid"),
    (16, "ReloadType"),
    (17, "TasksToJobs"),
    (18, "CalculateFullReloadList"),
    (19, "GetScriptStructType"),
    (20, "GetScriptStructTypeNoLoad"),
    (21, "GetChildStructTypes"),
    (22, "CreateObject"),
    (23, "CreateObject"),
    (24, "CreateStruct"),
    (25, "CreateArray"),
    (26, "CreateArray"),
    (27, "BindNativeMethod"),
    (28, "SetCallableFromTasklets"),
    (29, "SetCallableFromTasklets"),
    (30, "ForEachBoundObject"),
    (31, "FindBoundObject"),
    (32, "MoveBoundObjects"),
    (33, "ResetAllBoundObjects"),
    (34, "CastObject"),
    (35, "SetPropertyValue"),
    (36, "GetPropertyValue"),
    (37, "GetVariableValue"),
    (38, "GetVariableValue"),
    (39, "HandleImplementsEvent"),
    (40, "AddEventRelay"),
    (41, "RemoveEventRelay"),
    (42, "RemoveAllEventRelays"),
    (43, "SendEvent"),
    (44, "DispatchStaticCall"),
    (45, "DispatchMethodCall"),
    (46, "DispatchMethodCall"),
    (47, "DispatchUnboundMethodCall"),
    (48, "IsWaitingOnLatent"),
    (49, "ReturnFromLatent"),
    (50, "GetErrorLogger"),
    (51, "GetObjectHandlePolicy"),
    (52, "GetObjectHandlePolicy"),
    (53, "GetObjectBindPolicy"),
    (54, "GetObjectBindPolicy"),
    (55, "GetSavePatcherInterface"),
    (56, "RegisterForLogEvent"),
    (57, "UnregisterForLogEvent"),
    (58, "RegisterForStatsEvent"),
    (59, "UnregisterForStatsEvent"),
    (60, "PostCachedErrorToLogger"),
    (61, "PostCachedErrorToLogger"),
)


def load_header_paths(path: Path = HEADER_PATHS_JSON) -> Dict[str, str]:
    p = Path(path)
    if not p.is_file():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def apply_f4_decomp_enrichments(
    structs: Dict[str, dict],
    enums: Dict[str, dict],
    *,
    verbose: bool = True,
) -> Dict[str, int]:
    """Fill 0-byte opaque stubs / missing Havok types and attach header-path descriptions."""
    filled = 0
    added = 0
    enums_added = 0
    described = 0

    if _LIP_SYNC_STATE_ENUM["full_name"] not in enums:
        enums[_LIP_SYNC_STATE_ENUM["full_name"]] = dict(_LIP_SYNC_STATE_ENUM)
        enums_added += 1

    for template in _STUB_FILLS:
        key = template["full_name"]
        existing = structs.get(key)
        if existing is None:
            entry = dict(template)
            entry["fields"] = [dict(f) for f in template["fields"]]
            structs[key] = entry
            added += 1
        elif int(existing.get("size") or 0) == 0 and not existing.get("fields"):
            existing["size"] = template["size"]
            existing["record_kind"] = template["record_kind"]
            existing["has_vtable"] = template["has_vtable"]
            existing["bases"] = list(template["bases"])
            if "pdb_bases" in template:
                existing["pdb_bases"] = list(template["pdb_bases"])
            existing["fields"] = [dict(f) for f in template["fields"]]
            if template.get("description") and not existing.get("description"):
                existing["description"] = template["description"]
            filled += 1

    header_paths = load_header_paths()
    if header_paths:
        for st in structs.values():
            if st.get("description"):
                continue
            name = st.get("name") or ""
            full = st.get("full_name") or ""
            rel = (
                header_paths.get(full)
                or header_paths.get(full[4:] if full.startswith("RE::") else full)
                or header_paths.get(name)
            )
            if rel:
                st["description"] = f"Original header: {rel} (f4_decomp CC0-1.0)"
                described += 1

    if verbose and (filled or added or described):
        print(
            f"  f4_decomp layouts: {filled} opaque stub(s) filled, {added} missing type(s) added, "
            f"{enums_added} enum(s) added, {described} source-header description(s)"
        )
    return {
        "filled": filled,
        "added": added,
        "enums_added": enums_added,
        "described": described,
    }
